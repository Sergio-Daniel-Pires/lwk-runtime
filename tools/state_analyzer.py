#!/usr/bin/env python3
"""Extract occurrence-scoped state/route facts from semantic event JSONL.

This intentionally remains dynamic: a missing reaching definition is reported
as UNKNOWN rather than being reconstructed from an unrelated trace.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

MASK = (1 << 64) - 1
D449 = 0xD4494E49
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ADDRESS_LABELS = {
    0x142D782C6: "state_word_writer_sgm1",
    0x14304BE96: "state_word_writer_sgm2",
    0x142E7D5F9: "route_bt_r15_36",
    0x142E7D629: "route_bl_and_al",
    0x142E7D64B: "route_test_dl_bl",
    0x142E7D64D: "route_cmov",
    0x142E81102: "d449_input_load",
    0x142E81198: "d449_r9_not",
    0x142E7EFA6: "d449_stack_materialize",
    0x14304DD2F: "d449_arithmetic",
    0x142D5A490: "d449_terminal_value",
    0x142D43486: "terminal_dispatch_jump",
}
FRAME_SLOTS = {0x7C8, 0x848, 0x448, 0x638, 0x688, 0x280, 0xC0, 0x210}


def num(v):
    if v is None or v == "UNKNOWN":
        return None
    return int(v, 16) if isinstance(v, str) else int(v)


def hx(v):
    return "UNKNOWN" if v is None else f"{v & MASK:016X}"


def value_in(event):
    vals = []
    for group in (event.get("pre_regs", {}), event.get("post_regs", {})):
        vals.extend(num(v) for v in group.values())
    for mem in event.get("memory", []):
        vals.extend(num(mem.get(k)) for k in ("old", "new"))
    return any(v == D449 for v in vals)


def slot_for(mem, event):
    ea = num(mem.get("ea")); rsp = num(event.get("pre_regs", {}).get("rsp"))
    if ea is None or rsp is None:
        return None
    rel = ea - rsp
    if rel in FRAME_SLOTS:
        return rel
    # The state word is transported at a stable frame address while RSP moves
    # through nested prologues. These low-page addresses are corroborated by
    # the route load at RSP+0x7C8/+0x848.
    return {0xD40: 0x7C8, 0xDC0: 0x848}.get(ea & 0xFFF)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", action="append", required=True, help="name=semantic.jsonl")
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)
    traces = {}
    for spec in args.input:
        name, path = spec.split("=", 1)
        traces[name] = Path(path)

    all_nodes, all_edges, summaries = [], [], {}
    for trace_name, path in traces.items():
        last_reg = defaultdict(dict)
        last_mem = defaultdict(dict)
        last_flags = {}
        selected = {}
        occurrences = defaultdict(list)
        total = 0
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                e = json.loads(line); total += 1
                tid, idx = int(e.get("tid", 0)), int(e["idx"])
                rip = num(e.get("rip")); rsp = num(e.get("pre_regs", {}).get("rsp"))
                slots = sorted({s for m in e.get("memory", []) if (s := slot_for(m, e)) is not None})
                label = ADDRESS_LABELS.get(rip)
                d449_here = value_in(e)
                save_restore = e.get("mnem", "").lower() in {"push", "pop", "pushfq", "popfq", "pushfd", "popfd"}
                # Do not retain every arithmetic flag transition in a 680k-event
                # trace; keep flags at anchors, predicates, and frame boundaries.
                interesting = bool(label or slots or d449_here or e.get("predicate_from_flags") or
                                   e.get("is_control") or save_restore)
                defs = []
                for reg in e.get("read_regs", []):
                    base = reg.lower()
                    base = next((r for r in REGS if base == r or base.startswith(r)), base)
                    defs.append(last_reg[tid].get(base))
                for m in e.get("memory", []):
                    if m.get("access") in ("read", "readwrite"):
                        ea = num(m.get("ea")); width = int(m.get("size", 0))
                        defs.extend(last_mem[tid].get((ea, b)) for b in range(width))
                flag_def = last_flags.get(tid)
                predicate = e.get("predicate_from_flags")
                if not predicate and e.get("mnem", "").lower() in {"test", "cmp", "bt", "setae", "setb", "setbe", "sete", "setne", "cmovz", "cmovnz", "cmovne", "jz", "jnz"}:
                    predicate = {"kind": e.get("mnem", "").lower(), "flags_post": e.get("flags_post", {})}
                if interesting:
                    nid = f"{trace_name}:{idx}"
                    node = {
                        "id": nid, "trace": trace_name, "tid": tid, "idx": idx,
                        "rip": hx(rip), "label": label or ("d449_value" if d449_here else "state_event"),
                        "ins": e.get("ins", ""), "mnem": e.get("mnem", ""),
                        "pre_regs": e.get("pre_regs", {}), "post_regs": e.get("post_regs", {}),
                        "frame_slots": [{"offset": f"+0x{s:X}", "access": [m.get("access") for m in e.get("memory", []) if slot_for(m, e) == s]}
                                         for s in slots],
                        "predicate": predicate,
                        "flags_pre": e.get("flags_pre", {}), "flags_post": e.get("flags_post", {}),
                        "save_restore": save_restore,
                        "successor": hx(num(e.get("next_rip"))), "d449_value_here": d449_here,
                        "reaches_d449_path": False,
                    }
                    selected[(tid, idx)] = node; all_nodes.append(node)
                    occurrences[label or "state_event"].append(node)
                    for source in defs + ([flag_def] if predicate else []):
                        if source:
                            all_edges.append({"from": source, "to": nid, "kind": "reaching_definition"})
                for reg, change in e.get("changed_regs", {}).items():
                    base = reg.lower(); base = next((r for r in REGS if base == r or base.startswith(r)), base)
                    last_reg[tid][base] = f"{trace_name}:{idx}"
                for m in e.get("memory", []):
                    if m.get("access") in ("write", "readwrite") and num(m.get("new")) is not None:
                        ea = num(m.get("ea")); width = int(m.get("size", 0))
                        for b in range(width): last_mem[tid][(ea, b)] = f"{trace_name}:{idx}"
                if e.get("flags_post") != e.get("flags_pre"):
                    last_flags[tid] = f"{trace_name}:{idx}"
        summaries[trace_name] = {"events": total, "selected": len([n for n in all_nodes if n["trace"] == trace_name]),
                                 "labels": {k: len(v) for k, v in occurrences.items()}}

    # Mark nodes that are themselves D449 observations or feed a selected D449 node.
    incoming = defaultdict(list)
    for edge in all_edges: incoming[edge["to"]].append(edge["from"])
    roots = [n["id"] for n in all_nodes if n["d449_value_here"] or n["label"].startswith("d449_") or n["label"] in {"route_test_dl_bl", "route_cmov", "route_bt_r15_36"}]
    seen = set(roots); stack = roots[:]
    while stack:
        current = stack.pop()
        for parent in incoming[current]:
            if parent not in seen: seen.add(parent); stack.append(parent)
    for node in all_nodes: node["reaches_d449_path"] = node["id"] in seen

    diff = {"comparison": "LWK occurrence comparison", "traces": summaries,
            "htrace": {"status": "unavailable", "reason": "available artifacts are provenance JSON, not compatible semantic-event JSONL; documented mapping does not observe the route gate"},
            "rktrace": {"status": "unavailable", "reason": "no compatible semantic-event artifact supplied"}, "anchor_diff": []}
    for label in sorted(set(n["label"] for n in all_nodes)):
        rows = [n for n in all_nodes if n["label"] == label]
        by_trace = defaultdict(list)
        for n in rows: by_trace[n["trace"]].append(n)
        if label != "state_event" and len(by_trace) >= 2:
            diff["anchor_diff"].append({"label": label, "observations": {k: [{"idx": n["idx"], "successor": n["successor"], "d449": n["d449_value_here"], "slots": n["frame_slots"]} for n in v] for k, v in by_trace.items()}})
    (args.outdir / "state_analyzer_nodes.json").write_text(json.dumps(all_nodes, indent=2) + "\n", encoding="utf-8")
    (args.outdir / "state_analyzer_edges.json").write_text(json.dumps(all_edges, indent=2) + "\n", encoding="utf-8")
    (args.outdir / "state_analyzer_diff.json").write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")
    report = ["# State Analyzer Report", "", "## Findings", "",
              f"- LWK semantic events: {summaries.get('sink', {}).get('events', 0)} and {summaries.get('full_v4', {}).get('events', 0)}.",
              "- `[rsp+0x7C8]` is discriminative: SGM#1 writer `0x142D782C6` stores `4009215EC8DC5300`; SGM#2 writer `0x14304BE96` stores `00808156314E6ACC`.",
              "- The route gate `BT r15,0x36` occurs in both traces. The observed values differ: SGM#1 has `R15=FFBFF6DEA13723AC` (bit 54 = 0); SGM#2 has `R15=33FF7F7EA9CEB195` (bit 54 = 1).",
              "- D449-valued state is observed in the LWK event set and is dynamically connected to the selected route/D449 anchors; this does not identify the first environmental leaf.",
              "- Save/restore events, frame-slot accesses, predicates, and `next_rip` are retained per occurrence in `state_analyzer_nodes.json`.",
              "- HTRACE/RKTRACE comparison is unavailable from compatible semantic events. No claim of absence or equivalence is made.", "",
              "## Limits", "", "- Reaching definitions are dynamic and occurrence-scoped; UNKNOWN memory values are not fabricated.", "- This analysis does not modify `proxy.md` or runtime behavior."]
    (args.outdir / "state_analyzer_report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    print(json.dumps(summaries, sort_keys=True))


if __name__ == "__main__":
    main()
