#!/usr/bin/env python3
"""Resolve SETcc predicates from the concrete operands in steps_full.log."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from triton import ARCH, Instruction, TritonContext

FLAG_WRITERS = {"add", "and", "bt", "cmp", "imul", "mul", "neg", "not", "or",
                "shl", "shr", "sub", "test", "xor"}
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
PART = {"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi",
        "dil": "rdi", "bpl": "rbp", "spl": "rsp"}


def condition(mnem, f):
    if mnem in {"setz", "sete"}: return f["ZF"] == 1
    if mnem in {"setnz", "setne"}: return f["ZF"] == 0
    if mnem in {"setnb", "setae", "setnc"}: return f["CF"] == 0
    if mnem in {"setb", "setc", "setnae"}: return f["CF"] == 1
    if mnem == "sets": return f["SF"] == 1
    if mnem == "setns": return f["SF"] == 0
    if mnem == "seto": return f["OF"] == 1
    if mnem == "setno": return f["OF"] == 0
    if mnem == "setp": return f["PF"] == 1
    if mnem == "setnp": return f["PF"] == 0
    if mnem in {"setg", "setnle"}: return f["ZF"] == 0 and f["SF"] == f["OF"]
    if mnem in {"setge", "setnl"}: return f["SF"] == f["OF"]
    if mnem in {"setl", "setnge"}: return f["SF"] != f["OF"]
    if mnem in {"setle", "setng"}: return f["ZF"] == 1 or f["SF"] != f["OF"]
    raise ValueError(mnem)


def flag_bits(value):
    return {"CF": (value >> 0) & 1, "PF": (value >> 2) & 1, "AF": (value >> 4) & 1,
            "ZF": (value >> 6) & 1, "SF": (value >> 7) & 1, "OF": (value >> 11) & 1}


def source_flags(source):
    ctx = TritonContext()
    ctx.setArchitecture(ARCH.X86_64)
    for name in REGS:
        value = source["pre_regs"].get(name)
        if value is not None and value != "UNKNOWN":
            ctx.setConcreteRegisterValue(getattr(ctx.registers, name), int(value, 16))
    for load in source.get("loads", []):
        value = int(load["value"], 16)
        ea = int(load["ea"], 16)
        for i in range(load["size"]):
            ctx.setConcreteMemoryValue(ea + i, (value >> (8 * i)) & 0xFF)
    inst = Instruction()
    inst.setAddress(int(source["rip"], 16))
    inst.setOpcode(bytes.fromhex(source["opcode"]))
    ctx.processing(inst)
    return flag_bits(ctx.getConcreteRegisterValue(ctx.registers.eflags))


def target_desc(ins):
    match = re.search(r"\bset[a-z]+\s+(.+)$", ins.lower())
    return match.group(1) if match else "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    events = [json.loads(line) for line in Path(args.events).read_text(encoding="utf-8").splitlines()]
    rows = []
    for pos, event in enumerate(events):
        mnem = event["mnem"]
        if not mnem.startswith("set"):
            continue
        source = next((x for x in reversed(events[:pos]) if x["mnem"] in FLAG_WRITERS), None)
        flags = source_flags(source) if source else {}
        rows.append({"idx": event["idx"], "rip": event["rip"], "setcc": event["ins"],
                     "target": target_desc(event["ins"]), "writer_idx": source["idx"],
                     "writer": source["ins"], "writer_inputs": source.get("inputs", []),
                     "flags": flags, "result": int(condition(mnem, flags))})
    zeros = [r for r in rows if r["result"] == 0]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        f.write("# SETcc predicates from original trace operands\n\n")
        f.write("| idx | destination | result | writer | flags |\n|---:|---|---:|---|---|\n")
        for r in rows:
            fs = " ".join(f"{k}={v}" for k, v in r["flags"].items())
            f.write(f"| {r['idx']} | `{r['target']}` | {r['result']} | `{r['writer']}` (idx {r['writer_idx']}) | `{fs}` |\n")
        f.write("\n## Zero Predicates\n\n")
        for r in zeros:
            f.write(f"- idx {r['idx']}: `{r['setcc']}` = 0; writer `{r['writer']}`; flags `{r['flags']}`; operands `{r['writer_inputs']}`.\n")
        f.write(f"\nTotal SETcc: {len(rows)}\nZero: {len(zeros)}\n")
    print(f"wrote {len(rows)} predicates ({len(zeros)} zero) to {out}")


if __name__ == "__main__":
    main()
