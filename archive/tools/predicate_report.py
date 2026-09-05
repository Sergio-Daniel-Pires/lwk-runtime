#!/usr/bin/env python3
"""Build a concrete SETcc report from a continuous Triton replay."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

FLAG_WRITERS = {
    "add", "and", "bt", "cmp", "imul", "mul", "neg", "not", "or",
    "shl", "shr", "sub", "test", "xor",
}


def setcc_condition(mnem: str, flags: dict[str, int]) -> bool:
    if mnem in {"setz", "sete"}:
        return flags["ZF"] == 1
    if mnem in {"setnz", "setne"}:
        return flags["ZF"] == 0
    if mnem in {"setnb", "setae", "setnc"}:
        return flags["CF"] == 0
    if mnem in {"setb", "setc", "setnae"}:
        return flags["CF"] == 1
    if mnem == "sets":
        return flags["SF"] == 1
    if mnem == "setns":
        return flags["SF"] == 0
    if mnem == "seto":
        return flags["OF"] == 1
    if mnem == "setno":
        return flags["OF"] == 0
    if mnem == "setp":
        return flags["PF"] == 1
    if mnem == "setnp":
        return flags["PF"] == 0
    if mnem in {"setg", "setnle"}:
        return flags["ZF"] == 0 and flags["SF"] == flags["OF"]
    if mnem in {"setge", "setnl"}:
        return flags["SF"] == flags["OF"]
    if mnem in {"setl", "setnge"}:
        return flags["SF"] != flags["OF"]
    if mnem in {"setle", "setng"}:
        return flags["ZF"] == 1 or flags["SF"] != flags["OF"]
    raise ValueError(f"unsupported SETcc: {mnem}")


def result(event: dict) -> int | None:
    stores = event.get("stores") or []
    if stores:
        return int(stores[0]["value"], 16) & 1
    changed = event.get("changed_regs") or {}
    if changed:
        value = next(iter(changed.values()))["new"]
        return int(value, 16) & 1
    outputs = event.get("outputs") or []
    if outputs:
        return int(outputs[0]["value"], 16) & 1
    match = re.search(r"\bset[a-z]+\s+(?:byte ptr\s+[^,]+|)([a-z][a-z0-9]*)$",
                      event.get("ins", "").lower())
    if match:
        target = match.group(1)
        base = {"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx",
                "sil": "rsi", "dil": "rdi", "bpl": "rbp", "spl": "rsp"}.get(target, target)
        if base.endswith(("b", "w", "d")) and base.startswith("r"):
            base = base[:-1]
        value = event.get("regs", {}).get(base)
        if value is not None:
            return int(value, 16) & 1
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--observed-events", default=None,
                    help="semantic_events.jsonl from the trace-guided run")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    events = [json.loads(line) for line in Path(args.events).read_text(encoding="utf-8").splitlines()]
    observed = {}
    if args.observed_events:
        observed = {event["idx"]: event for event in
                    (json.loads(line) for line in Path(args.observed_events).read_text(encoding="utf-8").splitlines())}
    rows = []
    for pos, event in enumerate(events):
        mnem = event.get("mnem", "").lower()
        if not re.fullmatch(r"set[a-z]+", mnem):
            continue
        source = None
        for previous in reversed(events[:pos]):
            if previous.get("mnem", "").lower() in FLAG_WRITERS:
                source = previous
                break
        flags = event.get("flags_before", {})
        expected = setcc_condition(mnem, flags)
        actual = result(event)
        observed_result = None
        observed_event = observed.get(event["idx"])
        if observed_event:
            observed_result = result({"ins": event["ins"], "post_regs": observed_event.get("post_regs", {}),
                                      "regs": observed_event.get("post_regs", {}),
                                      "stores": observed_event.get("stores", []),
                                      "outputs": observed_event.get("outputs", []),
                                      "changed_regs": observed_event.get("changed_regs", {})})
        rows.append({
            "idx": event["idx"],
            "rip": event["rip"],
            "setcc": event["ins"],
            "result": actual,
            "observed_result": observed_result,
            "condition_from_flags": int(expected),
            "flags": flags,
            "flag_writer_idx": source.get("idx") if source else None,
            "flag_writer_rip": source.get("rip") if source else None,
            "flag_writer": source.get("ins") if source else None,
            "flag_writer_regs": source.get("regs") if source else None,
            "consistent": actual == int(expected),
        })

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as handle:
        handle.write("# SETcc predicate report\n\n")
        handle.write("| idx | SETcc | result | flags | flag writer | why |\n")
        handle.write("|---:|---|---:|---|---|---|\n")
        for row in rows:
            why = f"ZF={row['flags']['ZF']} CF={row['flags']['CF']} SF={row['flags']['SF']} OF={row['flags']['OF']}"
            observed = "" if row["observed_result"] is None else f"; trace={row['observed_result']}"
            handle.write(f"| {row['idx']} | `{row['setcc']}` | {row['result']}{observed} | `{why}` | "
                         f"`{row['flag_writer']}` (idx {row['flag_writer_idx']}) | "
                         f"condition={row['condition_from_flags']} |\n")
        zeros = [row for row in rows if row["result"] == 0]
        handle.write("\n## Results Equal To Zero\n\n")
        for row in zeros:
            handle.write(f"- idx {row['idx']}: `{row['setcc']}` = 0 because `{row['flag_writer']}` "
                         f"left flags {row['flags']}; condition evaluates to "
                         f"{row['condition_from_flags']}.\n")
        handle.write(f"\nTotal SETcc: {len(rows)}\n")
        handle.write(f"SETcc equal to zero: {len(zeros)}\n")
    print(f"wrote {len(rows)} predicates ({len(zeros)} zero) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
