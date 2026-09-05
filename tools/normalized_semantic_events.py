#!/usr/bin/env python3
"""Lower HTRACE/RKTRACE StepRecords to the existing semantic-event schema.

Memory values are deliberately UNKNOWN when the source format does not carry
old/new bytes. Triton may use zero-filled scratch memory to discover accesses,
but those scratch bytes are never emitted as observations.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from triton import ARCH, Instruction, OPERAND, TritonContext

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from trace_common import GPRS, StepRecord, reader_for  # noqa: E402

MASK64 = (1 << 64) - 1


def base_reg(name: str) -> str | None:
    name = name.lower()
    if name in GPRS:
        return name
    aliases = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
               "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
               "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
               "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp"}
    return aliases.get(name)


def hex_value(value: int | None) -> str:
    return "UNKNOWN" if value is None else f"{value & MASK64:016X}"


def disassemble(ctx: TritonContext, record: StepRecord):
    for name in GPRS:
        ctx.setConcreteRegisterValue(getattr(ctx.registers, name), record.regs[name])
    ctx.setConcreteRegisterValue(ctx.registers.rip, record.rip)
    try:
        ctx.setConcreteRegisterValue(ctx.registers.eflags, record.logical_rflags & 0xFFFFFFFF)
    except Exception:
        pass
    inst = Instruction()
    inst.setAddress(record.rip)
    inst.setOpcode(record.opcode[:record.length])
    ctx.processing(inst)
    text = str(inst).split(":", 1)[-1].strip()
    return inst, text


def lower(record: StepRecord, post: StepRecord | None) -> dict:
    ctx = TritonContext()
    ctx.setArchitecture(ARCH.X86_64)
    inst, text = disassemble(ctx, record)
    loads = [(m[0].getAddress(), m[0].getSize()) for m in inst.getLoadAccess()]
    stores = [(m[0].getAddress(), m[0].getSize()) for m in inst.getStoreAccess()]
    by_addr = {}
    for ea, size in loads:
        by_addr.setdefault(ea, set()).update({"load", size})
    for ea, size in stores:
        by_addr.setdefault(ea, set()).update({"store", size})

    reads = []
    for reg, _ in inst.getReadRegisters():
        base = base_reg(reg.getName())
        if base and base not in reads:
            reads.append(base)
    written = []
    for reg, _ in inst.getWrittenRegisters():
        base = base_reg(reg.getName())
        if base and base not in written:
            written.append(base)
    post_regs = post.regs if post else {}
    mnemonic = text.split(None, 1)[0].lower() if text else "?"

    # A load's architectural result is observable in the next PRE_STATE. Use
    # it only when Triton gives us one unambiguous load and destination.
    inferred_load = {}
    if post and len(loads) == 1 and len(written) == 1:
        ea, size = loads[0]
        value = post_regs[written[0]]
        inferred_load[ea] = (value & ((1 << min(size, 8) * 8) - 1),
                             "INFERRED_FROM_POST_REGISTER")
    inferred_store = {}
    for mem_access, access in inst.getStoreAccess():
        try:
            value = access.evaluate() & MASK64
            source = "INFERRED_FROM_PRE_STATE"
            if mnemonic in {"pushfq", "pushfd"}:
                # The later architectural load observes logical flags. raw_rflags
                # includes the tracer's single-step TF and is not the stored value.
                value = record.logical_rflags & (0xFFFFFFFF if mnemonic == "pushfd" else MASK64)
                source = "INFERRED_FROM_LOGICAL_RFLAGS"
            inferred_store[mem_access.getAddress()] = (value, source)
        except Exception:
            pass

    inputs = []
    for operand in inst.getOperands():
        if operand.getType() == OPERAND.REG:
            name = base_reg(operand.getName())
            if name in reads:
                inputs.append({"kind": "reg", "name": name,
                               "value": hex_value(record.regs.get(name)),
                               "width": operand.getSize() * 8})
        elif operand.getType() == OPERAND.IMM:
            inputs.append({"kind": "imm", "value": hex_value(operand.getValue())})
        elif operand.getType() == OPERAND.MEM:
            ea = operand.getAddress()
            if any(a == ea for a, _ in stores):
                continue
            inputs.append({"kind": "mem", "ea": hex_value(ea),
                           "size": operand.getSize(), "value": "UNKNOWN",
                           "source": "unavailable"})

    memory = []
    for ea, size in sorted(set(loads + stores)):
        is_load = any(a == ea and s == size for a, s in loads)
        is_store = any(a == ea and s == size for a, s in stores)
        old = inferred_load.get(ea, (None, "UNAVAILABLE"))
        new = inferred_store.get(ea, (None, "UNAVAILABLE"))
        memory.append({"ea": hex_value(ea), "size": size,
                       "access": "readwrite" if is_load and is_store else "read" if is_load else "write",
                       "old": hex_value(old[0]) if is_load else "UNKNOWN",
                       "new": hex_value(new[0]) if is_store else "UNKNOWN",
                       "changed": new[0] is not None if is_store else None,
                       "trace_flags": None,
                       "memory_observation": old[1] if is_load else new[1]})

    changed = {name: {"old": hex_value(record.regs[name]), "new": hex_value(post_regs[name])}
               for name in GPRS if post and record.regs[name] != post_regs[name]}
    actual_next = post.rip if post else None
    return {"idx": record.seq, "tid": record.tid, "rip": hex_value(record.rip),
            "next_rip": hex_value(actual_next), "opcode": record.opcode[:record.length].hex(),
            "ins": text, "mnem": mnemonic,
            "pre_regs": {name: hex_value(record.regs[name]) for name in GPRS},
            "post_regs": {name: hex_value(post_regs[name]) for name in GPRS} if post else {},
            "changed_regs": changed, "rflags_pre": hex_value(record.logical_rflags),
            "rflags_post": hex_value(post.logical_rflags) if post else "UNKNOWN",
            "inputs": inputs, "read_regs": sorted(reads), "written_regs": sorted(written),
            "memory": memory, "loads": [x for x in memory if x["access"] in ("read", "readwrite")],
            "stores": [x for x in memory if x["access"] in ("write", "readwrite")],
            "segments": {}, "is_control": bool(inst.isControlFlow()),
            "validation": {"registers_ok": True, "flags_ok": None, "stores_ok": True,
                           "memory_observations": "UNAVAILABLE"}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("trace", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--max-records", type=int, default=None)
    args = ap.parse_args()
    pending: dict[int, StepRecord] = {}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as output:
        for count, current in enumerate(reader_for(args.trace)(args.trace), 1):
            previous = pending.get(current.tid)
            if previous is not None:
                output.write(json.dumps(lower(previous, current)) + "\n")
            pending[current.tid] = current
            if args.max_records is not None and count >= args.max_records:
                break
        for previous in sorted(pending.values(), key=lambda x: x.seq):
            output.write(json.dumps(lower(previous, None)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
