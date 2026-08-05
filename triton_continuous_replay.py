#!/usr/bin/env python3
"""Continuous Triton replay for the canonical-base investigation.

Unlike triton_trace_semantics.py, this runner keeps one TritonContext alive for
the entire instruction window. It therefore preserves flags and runtime stores.
The trace supplies the instruction sequence only; the initial registers and
stack come from the debugger snapshot and the new stack dump.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from triton import ARCH, Instruction, TritonContext

MASK64 = (1 << 64) - 1
FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')
REGS = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)

INITIAL = {
    "rax": 0x1,
    "rbx": 0x7258DE0938,
    "rcx": 0xFFFFFF8DA721F6C7,
    "rdx": 0x0000000F00159001,
    "rsi": 0xFFFFFF8DA721F69F,
    "rdi": 0x0,
    "rbp": 0xF0230B064264FE71,
    "rsp": 0x7258DDFF30,
    "r8": 0x0,
    "r9": 0x7258DE08D8,
    "r10": 0xFFFFFF8DA721F607,
    "r11": 0x7258DE0960,
    "r12": 0x1,
    "r13": 0xFE,
    "r14": 0xA8,
    "r15": 0x0,
}


def fields(line: str) -> dict[str, str]:
    out = {}
    for match in FIELD_RE.finditer(line):
        value = match.group("val")
        out[match.group("key")] = value[1:-1] if value.startswith('"') else value
    return out


def parse_hex(value: str) -> int:
    return int(value.strip().strip('"').replace("0x", ""), 16) & MASK64


def load_trace(path: Path, start: int, end: int):
    for index, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if index < start:
            continue
        if index > end:
            break
        if not line.startswith("STEP"):
            continue
        fld = fields(line)
        if "rip" not in fld or "ins" not in fld:
            continue
        yield index, parse_hex(fld["rip"]), fld["ins"]


def trace_registers(path: Path, index: int) -> dict[str, int]:
    for current, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if current != index or not line.startswith("STEP"):
            continue
        fld = fields(line)
        return {name: parse_hex(fld[name]) for name in REGS if name in fld}
    raise SystemExit(f"initial trace step {index} not found")


def flags(eflags: int) -> dict[str, int]:
    return {
        "CF": (eflags >> 0) & 1,
        "PF": (eflags >> 2) & 1,
        "AF": (eflags >> 4) & 1,
        "ZF": (eflags >> 6) & 1,
        "SF": (eflags >> 7) & 1,
        "OF": (eflags >> 11) & 1,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="steps_full.log")
    ap.add_argument("--stack", default="dump_stack_142F5F108.bin")
    ap.add_argument("--image", default="dump_image.bin")
    ap.add_argument("--out", default="out/triton_continuous_5f108_60500.jsonl")
    ap.add_argument("--start-idx", type=int, default=13117)
    ap.add_argument("--end-idx", type=int, default=13853)
    ap.add_argument("--image-base", type=lambda x: int(x, 0), default=0x140000000)
    ap.add_argument("--stack-base", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--initial-from-trace", action="store_true",
                    help="initialize GPRs from the first trace step instead of the new snapshot")
    args = ap.parse_args()

    regs = trace_registers(Path(args.trace), args.start_idx) if args.initial_from_trace else dict(INITIAL)
    stack_base = args.stack_base if args.stack_base is not None else regs["rsp"] - 0x200
    image = Path(args.image).read_bytes()
    stack = Path(args.stack).read_bytes()
    trace = list(load_trace(Path(args.trace), args.start_idx, args.end_idx))
    if not trace:
        raise SystemExit("no trace instructions in requested window")

    ctx = TritonContext()
    ctx.setArchitecture(ARCH.X86_64)
    for name, value in regs.items():
        ctx.setConcreteRegisterValue(getattr(ctx.registers, name), value)
    ctx.setConcreteRegisterValue(ctx.registers.eflags, 0x300)
    for offset, value in enumerate(stack):
        ctx.setConcreteMemoryValue(stack_base + offset, value)
    # The image is also data: replayed instructions can dereference mapped VAs.
    ctx.setConcreteMemoryAreaValue(args.image_base, image)

    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    events = []
    errors = []
    for index, rip, text in trace:
        offset = rip - args.image_base
        opcode = image[offset:offset + 15] if 0 <= offset < len(image) else b""
        before_flags = flags(ctx.getConcreteRegisterValue(ctx.registers.eflags))
        event = {"idx": index, "rip": f"{rip:016X}", "ins": text,
                 "flags_before": before_flags}
        if not opcode:
            event["error"] = "opcode unavailable"
            errors.append(event)
            events.append(event)
            continue
        instruction = Instruction()
        instruction.setAddress(rip)
        instruction.setOpcode(opcode)
        try:
            ctx.processing(instruction)
            after_flags = flags(ctx.getConcreteRegisterValue(ctx.registers.eflags))
            event["flags_after"] = after_flags
            event["regs"] = {
                name: f"{ctx.getConcreteRegisterValue(getattr(ctx.registers, name)) & MASK64:016X}"
                for name in REGS
            }
            event["mnem"] = text.split(None, 1)[0].lower()
            if event["mnem"].startswith(("set", "test", "cmp", "bt")):
                event["predicate"] = True
            stores = []
            for access, value in instruction.getStoreAccess():
                stores.append({
                    "ea": f"{access.getAddress():016X}",
                    "size": access.getSize(),
                    "value": f"{value.evaluate() & MASK64:016X}",
                })
            if stores:
                event["stores"] = stores
        except Exception as exc:
            event["error"] = f"{type(exc).__name__}: {exc}"
            errors.append(event)
        events.append(event)

    with output.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
    summary = {
        "start_idx": args.start_idx,
        "end_idx": args.end_idx,
        "instructions": len(events),
        "errors": len(errors),
        "stack_base": f"{stack_base:016X}",
        "final_regs": events[-1].get("regs", {}) if events else {},
    }
    summary_path = output.with_suffix(".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
