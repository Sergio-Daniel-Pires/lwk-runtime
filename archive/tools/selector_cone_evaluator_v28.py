#!/usr/bin/env python3
"""Concrete Triton evaluator for the extracted r9 cone."""

import argparse
import csv
import json
from pathlib import Path

from triton import ARCH, Instruction, TritonContext

REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
MASK64 = (1 << 64) - 1


def n(value):
    if value is None or value == "UNKNOWN":
        return None
    return int(str(value), 16)


def memory_value(value, size):
    return (n(value) or 0) & ((1 << (8 * size)) - 1)


def load_events(path):
    return [json.loads(line) for line in Path(path).open(encoding="utf-8") if line.strip()]


def set_memory(ctx, ea, size, value):
    for i in range(size):
        ctx.setConcreteMemoryValue(ea + i, (value >> (8 * i)) & 0xFF)


def evaluate(events, root_idx, word=None):
    if not events:
        raise RuntimeError("empty cone")
    ctx = TritonContext()
    ctx.setArchitecture(ARCH.X86_64)
    first = events[0]
    for reg in REGS:
        value = n((first.get("pre_regs") or {}).get(reg))
        if value is not None:
            ctx.setConcreteRegisterValue(getattr(ctx.registers, reg), value)
    ctx.setConcreteRegisterValue(ctx.registers.eflags, n(first.get("rflags_pre")) or 0x202)

    word_eas = []
    seeded = set()
    for event in events:
        for access in event.get("memory") or []:
            ea, size = n(access.get("ea")), int(access.get("size", 0) or 0)
            old = n(access.get("old"))
            if ea is not None and size and old is not None:
                value = memory_value(access.get("old"), size)
                for i in range(size):
                    if ea + i not in seeded:
                        ctx.setConcreteMemoryValue(ea + i, (value >> (8 * i)) & 0xFF)
                        seeded.add(ea + i)
        if int(event["idx"]) == 565995 or "movzx eax, word ptr [rax]" in event.get("ins", ""):
            for access in event.get("loads") or []:
                if int(access.get("size", 0) or 0) == 2 and n(access.get("ea")) is not None:
                    word_eas.append(n(access["ea"]))
    if word is not None:
        for ea in word_eas:
            set_memory(ctx, ea, 2, word)

    root_value = None
    for event in events:
        opcode = bytes.fromhex(event.get("opcode", ""))
        if not opcode:
            continue
        instruction = Instruction()
        instruction.setAddress(n(event["rip"]))
        instruction.setOpcode(opcode)
        ctx.processing(instruction)
        if int(event["idx"]) == root_idx:
            root_value = ctx.getConcreteRegisterValue(ctx.registers.r9) & 0xFF
    if root_value is None:
        raise RuntimeError("r9 root was not reached")
    return root_value


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--r60-events", type=Path, required=True)
    ap.add_argument("--r61-events", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("out/selector_v28/SELECTOR_2X2.csv"))
    args = ap.parse_args()
    cases = []
    for state, path in ((60, args.r60_events), (61, args.r61_events)):
        events = load_events(path)
        for mode, word in (("observed", None), ("DIRECT_WORD_INTERVENTION", 0x1F40), ("DIRECT_WORD_INTERVENTION", 0xFD34)):
            root_idx = 559288 if state == 60 else 567972
            value = evaluate(events, root_idx, word)
            cases.append({"state_round": state, "mode": mode, "word": "observed" if word is None else f"{word:04X}", "r9b": value})
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["state_round", "mode", "word", "r9b"])
        writer.writeheader()
        writer.writerows(cases)
    print(json.dumps(cases, indent=2))


if __name__ == "__main__":
    main()
