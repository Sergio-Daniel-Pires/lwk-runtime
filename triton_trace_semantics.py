#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
triton_trace_semantics.py  (camada 1 — P0)

Semantica x86-64 via libTriton, guiada pelo trace. O trace e a fonte da verdade
para valores concretos (STEP[i]=pre, STEP[i+1]=post). Triton fornece micro-
semantica: read/written registers, operands, loads/stores, AST, flags.

P0.1 MemoryOracle/MemoryOverlay:
  read:  overlay(runtime stores) -> trace slots sXXX -> dumps -> unknown
  write: EA/size via Triton getStoreAccess, valor via AST evaluate(),
         overlay byte-a-byte atualizado.
  loads/stores emitidos com ea/size/value/source.

P0.3 Eventos ricos:
  inputs/outputs prontos (kind/name/value/width) para o slicer virar so grafo.

Saidas:
  out/<outdir>/semantic_events.jsonl
  out/<outdir>/triton_mismatches.md
  out/<outdir>/instruction_coverage.md

Uso:
  python triton_trace_semantics.py --trace steps_full.log --manifest dump_manifest.json \
      --outdir out\\triton_full [--start-idx ..] [--end-idx ..]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from triton import TritonContext, ARCH, Instruction, OPERAND

MASK64 = (1 << 64) - 1

REG_BASES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')
SLOT_RE = re.compile(r"^s([0-9A-Fa-f]+)$")
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

GPR_PARTIAL = {
    "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi",
    "edi": "rdi", "ebp": "rbp", "esp": "rsp", "ax": "rax", "al": "rax", "ah": "rax",
    "bx": "rbx", "bl": "rbx", "bh": "rbx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "dx": "rdx", "dl": "rdx", "dh": "rdx", "si": "rsi", "sil": "rsi",
    "di": "rdi", "dil": "rdi", "bp": "rbp", "bpl": "rbp", "sp": "rsp", "spl": "rsp",
    "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11", "r12d": "r12",
    "r13d": "r13", "r14d": "r14", "r15d": "r15", "r8w": "r8", "r9w": "r9",
    "r10w": "r10", "r11w": "r11", "r12w": "r12", "r13w": "r13", "r14w": "r14",
    "r15w": "r15", "r8b": "r8", "r9b": "r9", "r10b": "r10", "r11b": "r11",
    "r12b": "r12", "r13b": "r13", "r14b": "r14", "r15b": "r15",
}


def parse_int(s) -> int | None:
    if s is None:
        return None
    s = str(s).strip().strip('"').replace("`", "")
    if not s or "?" in s or s.lower() == "unknown":
        return None
    if s.lower().startswith("0x"):
        s = s[2:]
    if not HEX_RE.fullmatch(s):
        return None
    return int(s, 16) & MASK64


def fmt(x: int | None) -> str:
    return "UNKNOWN" if x is None else f"{x:016X}"


def clean_ins(ins: str) -> str:
    return re.sub(r"\s+", " ", ins.strip().strip('"')).strip()


def parse_fields(line: str) -> dict[str, str]:
    fields = {}
    for m in FIELD_RE.finditer(line):
        val = m.group("val")
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[m.group("key")] = val
    return fields


def gpr_base(name: str) -> str | None:
    n = name.lower()
    if n in REG_BASES:
        return n
    if n.startswith("r") and len(n) == 3 and n[1:].isdigit():
        return f"r{n[1:]}"
    return GPR_PARTIAL.get(n)


class Region:
    __slots__ = ("name", "base", "size", "data")

    def __init__(self, name, base, size, data):
        self.name = name
        self.base = base
        self.size = size
        self.data = data

    def contains(self, va):
        return self.base <= va < self.base + self.size

    def read_bytes(self, va, n):
        off = va - self.base
        if off < 0 or off + n > len(self.data):
            return None
        return self.data[off:off + n]


def load_regions(manifest: Path) -> list[Region]:
    obj = json.loads(manifest.read_text(encoding="utf-8"))
    base_dir = manifest.parent
    out = []
    for r in obj.get("regions", []):
        fp = Path(r["file"])
        if not fp.is_absolute():
            fp = base_dir / fp
        data = fp.read_bytes() if fp.exists() else b""
        out.append(Region(r["name"], parse_int(r["base"]), parse_int(r["size"]), data))
    return out


class MemoryOracle:
    """overlay byte-a-byte + slots sXXX + dumps + politica de bytes desconhecidos."""

    def __init__(self, regions: list[Region], unknown_policy: str = "strict"):
        self.regions = regions
        self.overlay: dict[int, int] = {}
        self.src: dict[int, str] = {}
        self.policy = unknown_policy
        self.policy_value = None
        if self.policy.startswith("pattern:"):
            self.policy_value = int(self.policy.split(":", 1)[1], 16) & MASK64

    def _dump_byte(self, va: int):
        for r in self.regions:
            if r.contains(va):
                off = va - r.base
                if 0 <= off < len(r.data):
                    return r.data[off]
        return None

    def _policy_byte(self, ea: int, i: int) -> int:
        if self.policy == "zero":
            return 0
        if self.policy == "stable-hash":
            h = (ea + i) * 0x9E3779B97F4A7C15 & MASK64
            return h & 0xFF
        if self.policy_value is not None:
            return (self.policy_value >> (8 * (i & 7))) & 0xFF
        return 0

    def read(self, ea: int, size: int) -> tuple[int | None, str]:
        out = bytearray()
        saw_overlay = False
        saw_slot = False
        used_policy = False
        for i in range(size):
            b = self.overlay.get(ea + i)
            if b is not None:
                out.append(b)
                if self.src.get(ea + i) == "slot":
                    saw_slot = True
                else:
                    saw_overlay = True
                continue
            db = self._dump_byte(ea + i)
            if db is not None:
                out.append(db)
                continue
            if self.policy == "strict":
                return None, "unknown"
            out.append(self._policy_byte(ea, i))
            used_policy = True
        if saw_slot:
            return int.from_bytes(out, "little"), "slot"
        if saw_overlay:
            return int.from_bytes(out, "little"), "overlay"
        if used_policy:
            return int.from_bytes(out, "little"), f"policy:{self.policy}"
        return int.from_bytes(out, "little"), "dump"

    def write(self, ea: int, size: int, value: int, tag: str):
        for i in range(size):
            self.overlay[ea + i] = (value >> (8 * i)) & 0xFF
            self.src[ea + i] = tag

    def apply_slots(self, rsp: int | None, slots: dict[int, int]):
        if rsp is None:
            return
        for off, v in slots.items():
            ea = (rsp + off) & MASK64
            self.write(ea, 8, v, "slot")


class SemanticExtractor:
    def __init__(self, regions: list[Region], args):
        self.regions = regions
        self.args = args
        self.oracle = MemoryOracle(regions, getattr(args, "unknown_policy", "strict"))
        self.image = None
        for r in regions:
            if r.name == "image":
                self.image = r

    def _opcode_bytes(self, rip: int) -> bytes | None:
        if self.image is None:
            return None
        return self.image.read_bytes(rip, 15)

    def _apply_pre(self, ctx, pre: dict[str, int]):
        for base in REG_BASES:
            v = pre.get(base)
            if v is not None:
                ctx.setConcreteRegisterValue(getattr(ctx.registers, base), v)

    def _set_mem(self, ctx, addrs: list[tuple[int, int]]):
        for ea, size in addrs:
            v, src = self.oracle.read(ea, size)
            if v is None:
                continue
            for i in range(size):
                try:
                    ctx.setConcreteMemoryValue(ea + i, (v >> (8 * i)) & 0xFF)
                except Exception:
                    pass

    def _mem_addrs(self, inst) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
        loads, stores = [], []
        for m in inst.getLoadAccess():
            try:
                loads.append((m[0].getAddress(), m[0].getSize()))
            except Exception:
                pass
        for m in inst.getStoreAccess():
            try:
                stores.append((m[0].getAddress(), m[0].getSize()))
            except Exception:
                pass
        return loads, stores

    def _process(self, rip: int, ins: str, pre: dict[str, int], post: dict[str, int] | None = None):
        opcode = self._opcode_bytes(rip)
        if opcode is None:
            return {"opcode": None, "triton": "NO_OPCODE"}

        def run_once(set_mem_addrs):
            ctx = TritonContext()
            ctx.setArchitecture(ARCH.X86_64)
            self._apply_pre(ctx, pre)
            if set_mem_addrs:
                self._set_mem(ctx, set_mem_addrs)
            inst = Instruction()
            inst.setAddress(rip)
            inst.setOpcode(opcode)
            ctx.processing(inst)
            return ctx, inst

        ctx, inst = run_once(None)
        try:
            loads_a, stores_a = self._mem_addrs(inst)
        except Exception:
            loads_a, stores_a = [], []
        # 2a passada se houver acesso a memoria (concretiza via oracle)
        if loads_a or stores_a:
            ctx, inst = run_once(loads_a + stores_a)
            try:
                loads_a, stores_a = self._mem_addrs(inst)
            except Exception:
                pass
        size = inst.getSize()
        mnem = re.match(r"([a-zA-Z][a-zA-Z0-9]*)", ins)
        mnem = mnem.group(1).lower() if mnem else "?"
        # reads/writes
        read_bases = [gpr_base(r[0].getName()) for r in inst.getReadRegisters()]
        read_bases = [b for b in read_bases if b]
        written_ops = []
        for r in inst.getWrittenRegisters():
            name = r[0].getName().lower()
            base = gpr_base(name)
            if base in REG_BASES:
                width = r[0].getSize() * 8
                written_ops.append((base, width, post.get(base) if post else pre.get(base)))
        # operands ordenados
        inputs = []
        try:
            store_addrs = {a for a, _ in stores_a}
            load_addrs = {a for a, _ in loads_a}
            for op in inst.getOperands():
                t = op.getType()
                if t == OPERAND.REG:
                    base = gpr_base(op.getName())
                    if base in read_bases:
                        w = op.getSize() * 8
                        v = pre.get(base)
                        if v is not None and w < 64:
                            v &= (1 << w) - 1
                        inputs.append({"kind": "reg", "name": base, "value": fmt(v), "width": w})
                elif t == OPERAND.IMM:
                    inputs.append({"kind": "imm", "value": fmt(op.getValue() & MASK64)})
                elif t == OPERAND.MEM:
                    try:
                        ea = op.getAddress()
                        if ea in store_addrs:
                            continue
                        sz = op.getSize()
                        v, src = self.oracle.read(ea, sz)
                        inputs.append({"kind": "mem", "ea": f"{ea:016X}", "size": sz,
                                       "value": fmt(v), "source": src})
                    except Exception:
                        pass
        except Exception:
            pass
        # loads/stores estruturados
        loads = []
        for ea, sz in loads_a:
            v, src = self.oracle.read(ea, sz)
            try:
                tv = inst.getLoadAccess()
                expr_val = None
                for m in tv:
                    try:
                        if m[0].getAddress() == ea:
                            expr_val = m[1].evaluate()
                            break
                    except Exception:
                        pass
                if expr_val is not None:
                    v = expr_val & MASK64
                    src = "triton"
            except Exception:
                pass
            loads.append({"ea": f"{ea:016X}", "size": sz, "value": fmt(v), "source": src})
        stores = []
        for ea, sz in stores_a:
            try:
                val = None
                for m in inst.getStoreAccess():
                    if m[0].getAddress() == ea:
                        val = m[1].evaluate() & MASK64
                        break
            except Exception:
                val = None
            src_regs = [i["name"] for i in inputs if i["kind"] == "reg"]
            stores.append({"ea": f"{ea:016X}", "size": sz, "value": fmt(val),
                           "source_regs": src_regs, "source_expr": ""})
            if val is not None:
                self.oracle.write(ea, sz, val, "store")
        # outputs
        outputs = []
        for base, width, post in written_ops:
            if post is None:
                v = None
            else:
                v = post & MASK64
                if width < 64:
                    v &= (1 << width) - 1
            outputs.append({"kind": "reg", "name": base, "value": fmt(v), "width": width})
        for st in stores:
            outputs.append({"kind": "store", **st})
        return {
            "opcode": opcode[:size].hex(), "size": size, "mnem": mnem,
            "triton": "ok", "read_regs": sorted(set(read_bases)),
            "written_regs": sorted(set(b for b, _, _ in written_ops)),
            "inputs": inputs, "outputs": outputs,
            "loads": loads, "stores": stores,
            "symbolic_exprs": [str(e) for e in inst.getSymbolicExpressions()[:8]],
            "is_control": bool(inst.isControlFlow()),
            "is_cond_taken": bool(inst.isConditionTaken()) if inst.isControlFlow() else None,
            "triton_post": {b: ctx.getConcreteRegisterValue(getattr(ctx.registers, b))
                            for b in REG_BASES},
        }

    def run(self, trace: Path, outdir: Path):
        outdir.mkdir(parents=True, exist_ok=True)
        mismatches = []
        coverage: dict[str, dict] = {}
        total = 0
        prev = None
        ev_f = (outdir / "semantic_events.jsonl").open("w", encoding="utf-8")
        with trace.open("r", errors="replace", encoding="utf-8") as f:
            for i, line in enumerate(f):
                if not line.lstrip().startswith("STEP"):
                    continue
                fld = parse_fields(line)
                rip = parse_int(fld.get("rip"))
                if rip is None:
                    continue
                ins = clean_ins(fld.get("ins", ""))
                pre = {}
                slots = {}
                for k, v in fld.items():
                    kl = k.lower()
                    if kl in REG_BASES:
                        val = parse_int(v)
                        if val is not None:
                            pre[kl] = val
                    else:
                        sm = SLOT_RE.match(k)
                        if sm:
                            off = parse_int(sm.group(1))
                            val = parse_int(v)
                            if off is not None and val is not None:
                                slots[off] = val
                if prev is not None:
                    prev_idx, prev_rip, prev_ins, prev_pre, prev_slots = prev
                    if (self.args.start_idx is None or prev_idx >= self.args.start_idx) and \
                       (self.args.end_idx is None or prev_idx <= self.args.end_idx):
                        self._emit(prev_idx, prev_rip, prev_ins, prev_pre, prev_slots, pre,
                                   mismatches, coverage, ev_f)
                        total += 1
                # overlay sincronizado com os slots do STEP corrente
                self.oracle.apply_slots(pre.get("rsp"), slots)
                prev = (i, rip, ins, pre, slots)
                if self.args.end_idx is not None and i > self.args.end_idx + 1:
                    break
            if prev is not None and (self.args.start_idx is None or prev[0] >= self.args.start_idx) and \
               (self.args.end_idx is None or prev[0] <= self.args.end_idx):
                self._emit(prev[0], prev[1], prev[2], prev[3], prev[4], None, mismatches, coverage, ev_f)
                total += 1
        ev_f.close()
        self._write_reports(outdir, total, mismatches, coverage)

    def _emit(self, idx, rip, ins, pre, slots, post, mismatches, coverage, ev_f):
        self.oracle.apply_slots(pre.get("rsp"), slots)
        res = self._process(rip, ins, pre, post)
        changed = {}
        if post is not None:
            for b in REG_BASES:
                ov = pre.get(b)
                nv = post.get(b)
                if ov != nv:
                    changed[b] = {"old": fmt(ov), "new": fmt(nv)}
        validated = False
        reason = ""
        if post is not None:
            tp = res.get("triton_post") or {}
            ok = True
            for b, c in changed.items():
                tv = tp.get(b)
                pv = post.get(b)
                if tv is not None and pv is not None and (tv & MASK64) != (pv & MASK64):
                    ok = False
                    reason = f"{b} triton={tv:X} trace={pv:X}"
                    break
            validated = ok
        mnem = res.get("mnem", "?")
        cov = coverage.setdefault(mnem, {"total": 0, "validated": 0, "mismatch": 0, "examples": []})
        cov["total"] += 1
        if validated:
            cov["validated"] += 1
        else:
            cov["mismatch"] += 1
            if len(cov["examples"]) < 5:
                cov["examples"].append(f"idx={idx} {ins} ({reason})")
        if not validated and post is not None and reason:
            mismatches.append({"idx": idx, "rip": fmt(rip), "ins": ins, "reason": reason, "changed": changed})
        event = {
            "idx": idx, "rip": f"{rip:016X}", "ins": ins,
            "opcode": res.get("opcode"), "mnem": mnem, "triton": res.get("triton"),
            "pre_regs": {b: fmt(pre.get(b)) for b in REG_BASES},
            "post_regs": {b: fmt(post.get(b)) for b in REG_BASES} if post else {},
            "changed_regs": changed,
            "inputs": res.get("inputs") or [],
            "outputs": res.get("outputs") or [],
            "loads": res.get("loads") or [],
            "stores": res.get("stores") or [],
            "read_regs": res.get("read_regs") or [],
            "written_regs": res.get("written_regs") or [],
            "symbolic_exprs": res.get("symbolic_exprs") or [],
            "is_control": res.get("is_control"), "is_cond_taken": res.get("is_cond_taken"),
            "validated_by_trace": validated, "reason": reason,
        }
        ev_f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def _write_reports(self, outdir: Path, total, mismatches, coverage):
        md = ["# Triton mismatches (Triton != trace, sem flags)", "",
              f"- total: {total}", f"- mismatches: {len(mismatches)}", ""]
        for m in mismatches[:300]:
            md.append(f"- idx={m['idx']} rip={m['rip']} ins=\"{m['ins']}\" reason={m['reason']}")
        if len(mismatches) > 300:
            md.append(f"- ... ({len(mismatches)} total)")
        (outdir / "triton_mismatches.md").write_text("\n".join(md) + "\n", encoding="utf-8")

        cov = ["# Instruction coverage", "", f"- total: {total}", "",
               "| mnemonic | total | validated | mismatch |", "|---|---|---|---|"]
        for mnem in sorted(coverage, key=lambda x: -coverage[x]["total"]):
            c = coverage[mnem]
            cov.append(f"| {mnem} | {c['total']} | {c['validated']} | {c['mismatch']} |")
        cov.append("")
        cov.append("## Exemplos de mismatch")
        for mnem in sorted(coverage, key=lambda x: -coverage[x]["mismatch"]):
            c = coverage[mnem]
            if c["mismatch"]:
                cov.append(f"### {mnem}")
                for ex in c["examples"]:
                    cov.append(f"- {ex}")
        (outdir / "instruction_coverage.md").write_text("\n".join(cov) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="steps_full.log")
    ap.add_argument("--manifest", default="dump_manifest.json")
    ap.add_argument("--outdir", default="out/triton_semantics")
    ap.add_argument("--start-idx", type=int, default=None)
    ap.add_argument("--end-idx", type=int, default=None)
    ap.add_argument("--unknown-policy", default="strict",
                    help="strict|zero|pattern:AAAAAAAAAAAAAAAA|pattern:5555555555555555|"
                         "pattern:FFFFFFFFFFFFFFFF|pattern:E2E2E2E2E2E2E2E2|stable-hash")
    args = ap.parse_args()
    regions = load_regions(Path(args.manifest))
    ext = SemanticExtractor(regions, args)
    print(f"processing window {args.start_idx}..{args.end_idx} ...")
    ext.run(Path(args.trace), Path(args.outdir))
    print(f"wrote outputs to {args.outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
