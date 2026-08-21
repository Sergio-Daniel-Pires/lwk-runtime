#!/usr/bin/env python3
"""Concrete Triton replay of the selector slice for the two final rounds."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from triton import ARCH, Instruction, TritonContext

MASK64 = (1 << 64) - 1
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
IMAGE_BASE = 0x140000000
WORD_BASE = 0x142CBE0C0
WORD_READ = {60: 557311, 61: 565995}
TARGET = {60: 562595, 61: 571279}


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


def load_windows(path):
    wanted = set()
    for lo in WORD_READ.values():
        wanted.update(range(lo, lo + 5500))
    out = {60: [], 61: []}
    with path.open("r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line); idx = int(e["idx"])
            if idx not in wanted:
                continue
            for r, lo in WORD_READ.items():
                if lo <= idx <= TARGET[r]:
                    out[r].append(e)
    return out


def put_int(ctx, address, size, value):
    if value is None:
        return
    for i in range(size):
        ctx.setConcreteMemoryValue(address + i, (value >> (8 * i)) & 0xFF)


def replay(events, image, round_no, word):
    start = events[0]
    ctx = TritonContext(); ctx.setArchitecture(ARCH.X86_64)
    pre = start.get("pre_regs", {}) or {}
    for reg in REGS:
        value = n(pre.get(reg))
        if value is not None:
            ctx.setConcreteRegisterValue(getattr(ctx.registers, reg), value)
    eflags = n(start.get("rflags_pre"))
    ctx.setConcreteRegisterValue(ctx.registers.eflags, eflags if eflags is not None else 0x202)
    ctx.setConcreteMemoryAreaValue(IMAGE_BASE, image)

    # Seed each memory byte with its first observed pre-store/load value.
    seeded = set()
    for e in events:
        for key, value_key in (("loads", "old"), ("stores", "old")):
            for m in e.get(key, []) or []:
                ea = n(m.get("ea")); size = int(m.get("size", 0) or 0); value = n(m.get(value_key))
                if ea is None or not size or value is None:
                    continue
                for b in range(size):
                    if ea + b not in seeded:
                        ctx.setConcreteMemoryValue(ea + b, (value >> (8 * b)) & 0xFF)
                        seeded.add(ea + b)
    put_int(ctx, WORD_BASE + 2 * round_no, 2, word)

    target_rax = None; target_store = None; errors = []
    for e in events:
        rip = n(e.get("rip"));
        if rip is None:
            continue
        offset = rip - IMAGE_BASE
        opcode = image[offset:offset + 15] if 0 <= offset < len(image) else b""
        if not opcode:
            errors.append((int(e["idx"]), "opcode unavailable")); continue
        ins = Instruction(); ins.setAddress(rip); ins.setOpcode(opcode)
        try:
            ctx.processing(ins)
        except Exception as exc:
            errors.append((int(e["idx"]), f"{type(exc).__name__}: {exc}")); break
        if int(e["idx"]) == TARGET[round_no]:
            target_rax = ctx.getConcreteRegisterValue(ctx.registers.rax)
            target_store = [{"ea": f"{a.getAddress():016X}", "size": a.getSize(), "value": f"{v.evaluate() & MASK64:016X}"}
                            for a, v in ins.getStoreAccess()]
    rsp = n(start.get("pre_regs", {}).get("rsp"))
    target_offset = target_rax - rsp if target_rax is not None and rsp is not None else None
    return {"source_round": round_no, "word": f"{word & 0xFFFF:04X}", "target_rax": hx(target_rax),
            "target_offset": hx(target_offset), "P": int(target_offset == 0xE20) if target_offset is not None else "",
            "target_store": target_store, "errors": errors}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=Path, required=True)
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args(); args.outdir.mkdir(parents=True, exist_ok=True)
    windows = load_windows(args.events); image = args.image.read_bytes()
    cases = []
    for state_round in (60, 61):
        for word in (0x1F40, 0xFD34):
            print(f"replay state={state_round} word={word:04X}", flush=True)
            cases.append(replay(windows[state_round], image, state_round, word))
    with (args.outdir / "SELECTOR_COUNTERFACTUAL_2X2.json").open("w", encoding="utf-8") as f:
        json.dump(cases, f, indent=2); f.write("\n")
    fields = ["source_round", "word", "target_rax", "target_offset", "P", "errors"]
    with (args.outdir / "SELECTOR_COUNTERFACTUAL_2X2.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields); w.writeheader()
        for c in cases:
            w.writerow({k: json.dumps(c[k], sort_keys=True) if isinstance(c[k], (list, dict)) else c[k] for k in fields})
    print(json.dumps(cases, indent=2))


if __name__ == "__main__":
    main()
