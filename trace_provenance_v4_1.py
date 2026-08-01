#!/usr/bin/env python3
"""
trace_provenance_v4_1.py

Provenance streaming v4.1 para steps.log grande, com chain/backbone, leaves iterativo e expr compacta.

Entrada esperada, uma linha por instrucao, estado ANTES da instrucao:

  STEP rip=142E80DD1 prev=142E80DCE ins="and r14, rax" rax=0 ... r14=77C2... s10=...

Tambem aceita fallback tipo:

  142E80DD1 | and r14, rax | rip=142E80DD1 rax=...

O que faz:
  - Parseia STEP por instrucao.
  - Sincroniza estado observado de registradores e slots sXX.
  - Simula dataflow simples: mov/lea/not/neg/add/sub/and/or/xor/shl/shr/sar/imul/push/pop.
  - Mantem origem de regs e memorias concretas.
  - Explica origem de registrador/slot/endereco antes de um RIP.
  - Lista writes que produzem valores alvo.

Exemplos:

  python trace_provenance_v4_1.py steps.log --out-prefix out/prov

  python trace_provenance_v4_1.py steps.log \
    --out-prefix out/prov_77c2 \
    --value 77C2B62A816CFE8C \
    --at-rip 142E80DD1 \
    --explain-reg r14

  python trace_provenance_v4_1.py steps.log \
    --out-prefix out/prov_s10 \
    --at-rip 142E80F89 \
    --explain-slot s10

Notas:
  - Isso NAO e emulador completo.
  - Se uma instrucao nao for modelada, o proximo estado observado corrige a origem como OBSERVED_CHANGE.
  - Para fechar memoria, o writer precisa estar dentro do steps.log ou aparecer como mudanca observada em sXX.
"""

from __future__ import annotations

import argparse
import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

MASK64 = (1 << 64) - 1

REG_BASES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

REG_ALIASES: dict[str, tuple[str, int]] = {
    "rax": ("rax", 64), "eax": ("rax", 32), "ax": ("rax", 16), "al": ("rax", 8), "ah": ("rax", 8),
    "rbx": ("rbx", 64), "ebx": ("rbx", 32), "bx": ("rbx", 16), "bl": ("rbx", 8), "bh": ("rbx", 8),
    "rcx": ("rcx", 64), "ecx": ("rcx", 32), "cx": ("rcx", 16), "cl": ("rcx", 8), "ch": ("rcx", 8),
    "rdx": ("rdx", 64), "edx": ("rdx", 32), "dx": ("rdx", 16), "dl": ("rdx", 8), "dh": ("rdx", 8),
    "rsi": ("rsi", 64), "esi": ("rsi", 32), "si": ("rsi", 16), "sil": ("rsi", 8),
    "rdi": ("rdi", 64), "edi": ("rdi", 32), "di": ("rdi", 16), "dil": ("rdi", 8),
    "rbp": ("rbp", 64), "ebp": ("rbp", 32), "bp": ("rbp", 16), "bpl": ("rbp", 8),
    "rsp": ("rsp", 64), "esp": ("rsp", 32), "sp": ("rsp", 16), "spl": ("rsp", 8),
}
for i in range(8, 16):
    REG_ALIASES[f"r{i}"] = (f"r{i}", 64)
    REG_ALIASES[f"r{i}d"] = (f"r{i}", 32)
    REG_ALIASES[f"r{i}w"] = (f"r{i}", 16)
    REG_ALIASES[f"r{i}b"] = (f"r{i}", 8)

FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')
SLOT_RE = re.compile(r"^s([0-9A-Fa-f]+)$")
BRANCH_MNEMS = {
    "jmp", "call", "ret", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
    "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp",
}


def parse_int(s: str | None) -> Optional[int]:
    if s is None:
        return None
    s = str(s).strip().strip('"').replace("`", "")
    if not s or "?" in s:
        return None
    if s.lower().startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9A-Fa-f]+", s):
        return None
    return int(s, 16) & MASK64


def fmt(x: Optional[int]) -> str:
    return "UNKNOWN" if x is None else f"{x:016X}"


def norm_reg(op: str) -> Optional[tuple[str, int]]:
    return REG_ALIASES.get(op.strip().lower())


def is_reg(op: str) -> bool:
    return norm_reg(op) is not None


def clean_ins(ins: str) -> str:
    ins = ins.strip().strip('"')
    if "|" in ins:
        parts = [p.strip() for p in ins.split("|")]
        if len(parts) >= 2 and re.fullmatch(r"(?:0x)?[0-9A-Fa-f]{8,16}", parts[0]):
            ins = parts[1]
    ins = re.sub(r"\s+", " ", ins)
    return ins.strip()


def clean_op(op: str) -> str:
    op = op.strip().lower().replace("`", "")
    # Remove prefixes comuns do x64dbg/asm: qword ptr, ds:, ss:, etc.
    op = re.sub(r"\b(?:byte|word|dword|qword)\s+ptr\s+", "", op)
    op = re.sub(r"\b(?:byte|word|dword|qword|ptr)\b", "", op)
    op = re.sub(r"\b(?:ss|ds|cs|es|fs|gs):", "", op)
    op = re.sub(r"\s+", "", op)
    return op


def split_operands(s: str) -> list[str]:
    out, cur, depth = [], [], 0
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def parse_fields(line: str) -> dict[str, str]:
    fields = {}
    for m in FIELD_RE.finditer(line):
        val = m.group("val")
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[m.group("key")] = val
    return fields


@dataclass
class Step:
    idx: int
    raw: str
    rip: int
    prev: Optional[int]
    ins: str
    regs: dict[str, int] = field(default_factory=dict)
    slots: dict[int, int] = field(default_factory=dict)


@dataclass
class Node:
    nid: int
    kind: str
    text: str
    idx: int
    rip: Optional[int]
    ins: str
    value: Optional[int]
    deps: list[int] = field(default_factory=list)


@dataclass
class WriteEvent:
    idx: int
    rip: int
    ins: str
    dest: str
    value: Optional[int]
    node: int
    deps: list[int]


class Provenance:
    def __init__(self):
        self.nodes: list[Node] = []
        self.reg_origin: dict[str, int] = {}
        self.reg_value: dict[str, int] = {}
        self.mem_origin: dict[int, int] = {}
        self.mem_value: dict[int, int] = {}
        self.writes: list[WriteEvent] = []
        self.warnings: list[str] = []

    def new_node(self, kind: str, text: str, step: Optional[Step], value: Optional[int], deps: list[int] | None = None) -> int:
        nid = len(self.nodes)
        self.nodes.append(Node(
            nid=nid,
            kind=kind,
            text=text,
            idx=-1 if step is None else step.idx,
            rip=None if step is None else step.rip,
            ins="" if step is None else step.ins,
            value=value,
            deps=list(deps or []),
        ))
        return nid

    def const(self, value: int, step: Optional[Step]) -> int:
        return self.new_node("CONST", f"const {fmt(value)}", step, value, [])

    def sync_observed_state(self, step: Step):
        for r, v in step.regs.items():
            if r not in self.reg_origin:
                nid = self.new_node("INPUT_REG", f"{r} input at #{step.idx}", step, v, [])
                self.reg_origin[r] = nid
                self.reg_value[r] = v
            elif self.reg_value.get(r) != v:
                old = self.reg_value.get(r)
                nid = self.new_node("OBSERVED_REG_CHANGE", f"{r} observed {fmt(old)} -> {fmt(v)} before #{step.idx}", step, v, [])
                self.reg_origin[r] = nid
                self.reg_value[r] = v

        rsp = step.regs.get("rsp")
        if rsp is not None:
            for off, v in step.slots.items():
                addr = (rsp + off) & MASK64
                if addr not in self.mem_origin:
                    nid = self.new_node("INPUT_SLOT", f"[rsp+0x{off:X}] input at #{step.idx} addr={fmt(addr)}", step, v, [])
                    self.mem_origin[addr] = nid
                    self.mem_value[addr] = v
                elif self.mem_value.get(addr) != v:
                    old = self.mem_value.get(addr)
                    nid = self.new_node(
                        "OBSERVED_MEM_CHANGE",
                        f"[rsp+0x{off:X}] observed {fmt(old)} -> {fmt(v)} before #{step.idx} addr={fmt(addr)}",
                        step,
                        v,
                        [],
                    )
                    self.mem_origin[addr] = nid
                    self.mem_value[addr] = v

    def read_reg(self, reg: str, step: Step) -> tuple[Optional[int], int]:
        nr = norm_reg(reg)
        if nr is None:
            nid = self.new_node("UNKNOWN_REG", f"unknown reg {reg}", step, None, [])
            return None, nid
        base, width = nr
        value = self.reg_value.get(base)
        origin = self.reg_origin.get(base)
        if origin is None:
            origin = self.new_node("INPUT_REG", f"{base} implicit input at #{step.idx}", step, value, [])
            self.reg_origin[base] = origin
        if value is not None:
            if width == 32:
                value &= 0xFFFFFFFF
            elif width == 16:
                value &= 0xFFFF
            elif width == 8:
                value &= 0xFF
        return value, origin

    def write_reg(self, reg: str, value: Optional[int], node: int, step: Step):
        nr = norm_reg(reg)
        if nr is None:
            self.warnings.append(f"#{step.idx} {fmt(step.rip)} cannot write unknown reg {reg}")
            return
        base, width = nr
        if value is not None:
            if width == 32:
                value &= 0xFFFFFFFF
            elif width == 16:
                old = self.reg_value.get(base, 0)
                value = (old & ~0xFFFF) | (value & 0xFFFF)
            elif width == 8:
                old = self.reg_value.get(base, 0)
                value = (old & ~0xFF) | (value & 0xFF)
            else:
                value &= MASK64
        self.reg_origin[base] = node
        if value is not None:
            self.reg_value[base] = value
        self.writes.append(WriteEvent(step.idx, step.rip, step.ins, base, value, node, self.nodes[node].deps))

    def read_mem(self, addr: Optional[int], step: Step, label: str) -> tuple[Optional[int], int]:
        if addr is None:
            nid = self.new_node("UNKNOWN_MEM_READ", f"read {label} unknown addr", step, None, [])
            return None, nid
        value = self.mem_value.get(addr)
        origin = self.mem_origin.get(addr)
        if origin is None:
            nid = self.new_node("EXTERNAL_MEM_READ", f"external mem {label} addr={fmt(addr)}", step, value, [])
            self.mem_origin[addr] = nid
            origin = nid
        return value, origin

    def write_mem(self, addr: Optional[int], value: Optional[int], node: int, step: Step, label: str):
        if addr is None:
            self.warnings.append(f"#{step.idx} {fmt(step.rip)} cannot write unknown mem {label}")
            return
        self.mem_origin[addr] = node
        if value is not None:
            self.mem_value[addr] = value & MASK64
        self.writes.append(WriteEvent(step.idx, step.rip, step.ins, f"mem[{fmt(addr)}]", value, node, self.nodes[node].deps))

    def eval_address(self, memop: str, step: Step) -> tuple[Optional[int], list[int], str]:
        inside = memop[memop.find("[") + 1: memop.rfind("]")]
        expr = inside.replace("-", "+-")
        terms = [t for t in expr.split("+") if t]
        total = 0
        deps: list[int] = []
        for t in terms:
            sign = 1
            if t.startswith("-"):
                sign = -1
                t = t[1:]
            if "*" in t:
                a, b = t.split("*", 1)
                if is_reg(a):
                    v, n = self.read_reg(a, step)
                    scale = parse_int(b) if parse_int(b) is not None else int(b, 10)
                    if v is None:
                        return None, deps + [n], inside
                    total = (total + sign * ((v * scale) & MASK64)) & MASK64
                    deps.append(n)
                else:
                    self.warnings.append(f"#{step.idx} unsupported address term {t}")
                    return None, deps, inside
            elif is_reg(t):
                v, n = self.read_reg(t, step)
                if v is None:
                    return None, deps + [n], inside
                total = (total + sign * v) & MASK64
                deps.append(n)
            else:
                imm = parse_int(t)
                if imm is None:
                    self.warnings.append(f"#{step.idx} unsupported address imm {t}")
                    return None, deps, inside
                total = (total + sign * imm) & MASK64
        return total & MASK64, deps, inside

    def eval_operand(self, op: str, step: Step) -> tuple[Optional[int], int, str]:
        op = clean_op(op)
        if not op:
            nid = self.new_node("UNKNOWN_OPERAND", "empty operand", step, None, [])
            return None, nid, op
        if is_reg(op):
            v, n = self.read_reg(op, step)
            return v, n, op
        if op.startswith("[") and op.endswith("]"):
            addr, deps, expr = self.eval_address(op, step)
            v, n = self.read_mem(addr, step, op)
            if deps:
                addr_node = self.new_node("ADDR", f"addr {expr} = {fmt(addr)}", step, addr, deps)
                n = self.new_node("MEM_READ", f"read {op} addr={fmt(addr)}", step, v, [n, addr_node])
            return v, n, op
        imm = parse_int(op)
        if imm is not None:
            n = self.const(imm, step)
            return imm, n, op
        nid = self.new_node("UNKNOWN_OPERAND", f"unknown operand {op}", step, None, [])
        return None, nid, op

    def assign_dest(self, dest: str, value: Optional[int], node: int, step: Step):
        dest = clean_op(dest)
        if is_reg(dest):
            self.write_reg(dest, value, node, step)
            return
        if dest.startswith("[") and dest.endswith("]"):
            addr, deps, expr = self.eval_address(dest, step)
            if deps:
                addr_node = self.new_node("ADDR", f"addr {expr} = {fmt(addr)}", step, addr, deps)
                node = self.new_node("MEM_WRITE", f"write {dest} addr={fmt(addr)}", step, value, [node, addr_node])
            self.write_mem(addr, value, node, step, dest)
            return
        self.warnings.append(f"#{step.idx} {fmt(step.rip)} unsupported dest {dest}")

    def binop(self, name: str, a: Optional[int], b: Optional[int]) -> Optional[int]:
        if a is None or b is None:
            return None
        if name == "add": return (a + b) & MASK64
        if name == "sub": return (a - b) & MASK64
        if name == "and": return a & b
        if name == "or": return a | b
        if name == "xor": return a ^ b
        if name == "shl": return (a << (b & 0x3F)) & MASK64
        if name == "shr": return (a & MASK64) >> (b & 0x3F)
        if name == "sar":
            count = b & 0x3F
            signed = a if a < (1 << 63) else a - (1 << 64)
            return (signed >> count) & MASK64
        if name == "imul": return (a * b) & MASK64
        return None

    def process_instruction(self, step: Step):
        ins = step.ins
        if not ins:
            return

        m = re.match(r"([a-zA-Z][a-zA-Z0-9]*)\s*(.*)$", ins)
        if not m:
            return

        mnem = m.group(1).lower()
        ops_raw = split_operands(m.group(2))
        ops = [clean_op(x) for x in ops_raw if x.strip()]

        # Instrucoes sem efeito direto em dataflow de regs/mem que estamos rastreando.
        # Para provenance concreto, elas podem afetar FLAGS, mas sem rastrear flags
        # elas so poluem warnings. cmov/set sao modelados abaixo.
        ignored = {
            "nop", "test", "cmp", "bt",
            "jmp", "call", "ret",
            "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
            "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno",
            "jnb", "jna", "jnbe", "jnl", "jnle", "jp", "jnp",
            "pushfq", "popfq", "clc", "stc", "cmc",
        }
        if mnem in ignored:
            return

        try:
            if mnem in {"mov", "movzx", "movsxd", "movsx"} and len(ops) == 2:
                v, n, _ = self.eval_operand(ops[1], step)
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[1]}", step, v, [n])
                self.assign_dest(ops[0], v, node, step)
                return

            if mnem == "lea" and len(ops) == 2:
                src = ops[1]
                if src.startswith("[") and src.endswith("]"):
                    addr, deps, expr = self.eval_address(src, step)
                    node = self.new_node("LEA", f"{ops[0]} = &({expr})", step, addr, deps)
                    self.assign_dest(ops[0], addr, node, step)
                return

            if mnem in {"not", "neg"} and len(ops) == 1:
                old_v, old_n, _ = self.eval_operand(ops[0], step)
                if mnem == "not":
                    v = None if old_v is None else (~old_v) & MASK64
                else:
                    v = None if old_v is None else (-old_v) & MASK64
                node = self.new_node(mnem.upper(), f"{ops[0]} = {mnem}({ops[0]})", step, v, [old_n])
                self.assign_dest(ops[0], v, node, step)
                return

            if mnem in {"inc", "dec"} and len(ops) == 1:
                old_v, old_n, _ = self.eval_operand(ops[0], step)
                if old_v is None:
                    v = None
                elif mnem == "inc":
                    v = (old_v + 1) & MASK64
                else:
                    v = (old_v - 1) & MASK64
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[0]} {mnem}", step, v, [old_n])
                self.assign_dest(ops[0], v, node, step)
                return

            if mnem in {"add", "sub", "and", "or", "xor", "shl", "shr", "sar"} and len(ops) == 2:
                # xor reg, reg -> zero.
                if mnem == "xor" and ops[0] == ops[1] and is_reg(ops[0]):
                    n0 = self.const(0, step)
                    node = self.new_node("ZERO_IDIOM", f"{ops[0]} = 0 via xor same reg", step, 0, [n0])
                    self.assign_dest(ops[0], 0, node, step)
                    return

                a_v, a_n, _ = self.eval_operand(ops[0], step)
                b_v, b_n, _ = self.eval_operand(ops[1], step)
                v = self.binop(mnem, a_v, b_v)
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[0]} {mnem} {ops[1]}", step, v, [a_n, b_n])
                self.assign_dest(ops[0], v, node, step)
                return

            if mnem in {"adc", "sbb"} and len(ops) == 2:
                # Carry/borrow vem de FLAGS; sem flags exatas, criamos origem composta.
                # O proximo STEP observado corrige o valor concreto, se necessario.
                a_v, a_n, _ = self.eval_operand(ops[0], step)
                b_v, b_n, _ = self.eval_operand(ops[1], step)
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[0]} {mnem} {ops[1]} + FLAGS", step, None, [a_n, b_n])
                self.assign_dest(ops[0], None, node, step)
                return

            if mnem in {"rol", "ror"} and len(ops) == 2:
                a_v, a_n, _ = self.eval_operand(ops[0], step)
                b_v, b_n, _ = self.eval_operand(ops[1], step)
                width = 64
                nr = norm_reg(ops[0])
                if nr is not None:
                    width = nr[1]
                if a_v is None or b_v is None:
                    v = None
                else:
                    cnt = b_v % width
                    mask = (1 << width) - 1
                    av = a_v & mask
                    if cnt == 0:
                        v = av
                    elif mnem == "rol":
                        v = ((av << cnt) | (av >> (width - cnt))) & mask
                    else:
                        v = ((av >> cnt) | (av << (width - cnt))) & mask
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[0]} {mnem} {ops[1]}", step, v, [a_n, b_n])
                self.assign_dest(ops[0], v, node, step)
                return

            if mnem in {"rcl", "rcr"} and len(ops) == 2:
                # Rotate through carry depende de FLAGS. Mantem deps, valor concreto sera ajustado pelo STEP seguinte.
                a_v, a_n, _ = self.eval_operand(ops[0], step)
                b_v, b_n, _ = self.eval_operand(ops[1], step)
                node = self.new_node(mnem.upper(), f"{ops[0]} = {ops[0]} {mnem} {ops[1]} through FLAGS", step, None, [a_n, b_n])
                self.assign_dest(ops[0], None, node, step)
                return

            if mnem == "imul":
                if len(ops) == 2:
                    a_v, a_n, _ = self.eval_operand(ops[0], step)
                    b_v, b_n, _ = self.eval_operand(ops[1], step)
                    v = self.binop("imul", a_v, b_v)
                    node = self.new_node("IMUL", f"{ops[0]} = {ops[0]} * {ops[1]}", step, v, [a_n, b_n])
                    self.assign_dest(ops[0], v, node, step)
                    return
                if len(ops) == 3:
                    b_v, b_n, _ = self.eval_operand(ops[1], step)
                    c_v, c_n, _ = self.eval_operand(ops[2], step)
                    v = self.binop("imul", b_v, c_v)
                    node = self.new_node("IMUL3", f"{ops[0]} = {ops[1]} * {ops[2]}", step, v, [b_n, c_n])
                    self.assign_dest(ops[0], v, node, step)
                    return

            if mnem in {"mul"} and len(ops) == 1:
                # mul usa acumulador implicito; deixamos abstrato.
                v, n, _ = self.eval_operand(ops[0], step)
                rax_v, rax_n = self.read_reg("rax", step)
                node = self.new_node("MUL_ABSTRACT", f"rax/rdx = rax * {ops[0]}", step, None, [rax_n, n])
                self.write_reg("rax", None, node, step)
                self.write_reg("rdx", None, node, step)
                return

            if mnem in {"div", "idiv"} and len(ops) == 1:
                v, n, _ = self.eval_operand(ops[0], step)
                rax_v, rax_n = self.read_reg("rax", step)
                rdx_v, rdx_n = self.read_reg("rdx", step)
                node = self.new_node(mnem.upper() + "_ABSTRACT", f"rax/rdx = rdx:rax {mnem} {ops[0]}", step, None, [rax_n, rdx_n, n])
                self.write_reg("rax", None, node, step)
                self.write_reg("rdx", None, node, step)
                return

            if mnem.startswith("cmov") and len(ops) == 2:
                # Condicao vem de FLAGS. Como o trace seguinte traz estado concreto,
                # essa origem composta e corrigida se a decisao concreta nao bater.
                dst_v, dst_n, _ = self.eval_operand(ops[0], step)
                src_v, src_n, _ = self.eval_operand(ops[1], step)
                node = self.new_node(mnem.upper(), f"{ops[0]} = conditional({ops[0]}, {ops[1]})", step, src_v, [dst_n, src_n])
                self.assign_dest(ops[0], src_v, node, step)
                return

            if mnem.startswith("set") and len(ops) == 1:
                # setcc escreve 0/1, mas depende de FLAGS. Valor concreto aparece no proximo STEP.
                node = self.new_node(mnem.upper(), f"{ops[0]} = 0/1 from FLAGS", step, None, [])
                self.assign_dest(ops[0], None, node, step)
                return

            if mnem == "push" and len(ops) == 1:
                rsp = self.reg_value.get("rsp")
                v, n, _ = self.eval_operand(ops[0], step)
                addr = None if rsp is None else (rsp - 8) & MASK64
                node = self.new_node("PUSH", f"push {ops[0]}", step, v, [n])
                self.write_mem(addr, v, node, step, f"[rsp-8]")
                rsp_node = self.new_node("RSP_PUSH", "rsp = rsp - 8", step, addr, [self.reg_origin.get("rsp", n)])
                self.write_reg("rsp", addr, rsp_node, step)
                return

            if mnem == "pop" and len(ops) == 1:
                rsp = self.reg_value.get("rsp")
                v, n = self.read_mem(rsp, step, "[rsp]")
                node = self.new_node("POP", f"{ops[0]} = pop [rsp]", step, v, [n])
                self.assign_dest(ops[0], v, node, step)
                new_rsp = None if rsp is None else (rsp + 8) & MASK64
                rsp_node = self.new_node("RSP_POP", "rsp = rsp + 8", step, new_rsp, [self.reg_origin.get("rsp", n)])
                self.write_reg("rsp", new_rsp, rsp_node, step)
                return

            # Conversoes raras. Modelagem simples suficiente para reduzir warnings.
            if mnem == "cwde":
                eax_v, eax_n = self.read_reg("eax", step)
                if eax_v is None:
                    v = None
                else:
                    ax = eax_v & 0xFFFF
                    v = ax | 0xFFFF0000 if (ax & 0x8000) else ax
                node = self.new_node("CWDE", "eax = sign_extend(ax)", step, v, [eax_n])
                self.write_reg("eax", v, node, step)
                return

            if mnem == "cbw":
                ax_v, ax_n = self.read_reg("ax", step)
                if ax_v is None:
                    v = None
                else:
                    al = ax_v & 0xFF
                    v = al | 0xFF00 if (al & 0x80) else al
                node = self.new_node("CBW", "ax = sign_extend(al)", step, v, [ax_n])
                self.write_reg("ax", v, node, step)
                return

            self.warnings.append(f"#{step.idx} {fmt(step.rip)} unsupported semantic ins: {ins}")
        except Exception as e:
            self.warnings.append(f"#{step.idx} {fmt(step.rip)} exception while processing {ins}: {e}")

    def explain_tree(self, node_id: int, max_depth: int = 30, max_nodes: int = 300) -> str:
        lines: list[str] = []
        seen: set[int] = set()
        def rec(nid: int, depth: int):
            if len(lines) >= max_nodes:
                lines.append("  " * depth + "... truncated by max_nodes")
                return
            if nid < 0 or nid >= len(self.nodes):
                lines.append("  " * depth + f"bad node {nid}")
                return
            n = self.nodes[nid]
            pad = "  " * depth
            cycle = " [seen]" if nid in seen else ""
            lines.append(f"{pad}#{nid} {n.kind} value={fmt(n.value)} rip={fmt(n.rip)} idx={n.idx} {n.text} | ins={n.ins}{cycle}")
            if depth >= max_depth:
                if n.deps:
                    lines.append(pad + "  ... max_depth")
                return
            if nid in seen:
                return
            seen.add(nid)
            for d in n.deps:
                rec(d, depth + 1)
        rec(node_id, 0)
        return "\n".join(lines)


    # -------------------------
    # V4: compact/backbone views
    # -------------------------

    def data_deps(self, nid: int, include_addr: bool = False) -> list[int]:
        """Deps de dados. Por padrao remove subarvores de endereco/RSP."""
        if nid < 0 or nid >= len(self.nodes):
            return []
        out: list[int] = []
        for d in self.nodes[nid].deps:
            if d < 0 or d >= len(self.nodes):
                continue
            dk = self.nodes[d].kind
            if not include_addr and dk in {"ADDR", "RSP_PUSH", "RSP_POP"}:
                continue
            out.append(d)
        return out

    def primary_dep(self, nid: int, include_addr: bool = False) -> Optional[int]:
        """Escolhe o proximo no da cadeia principal/backbone."""
        if nid < 0 or nid >= len(self.nodes):
            return None
        n = self.nodes[nid]
        deps = self.data_deps(nid, include_addr=include_addr)
        if not deps:
            return None

        # Wrapper de memoria: primeiro dep costuma ser origem real; ADDR fica fora.
        if n.kind in {"MEM_READ", "MEM_WRITE"}:
            return deps[0]

        # Mov/alias: seguir origem direta.
        if n.kind in {"MOV", "MOVZX", "MOVSX", "MOVSXD", "LEA"}:
            return deps[0]

        # cmov modelado como [old_dst, src]; se src bate no valor final, seguir src.
        if n.kind.startswith("CMOV") and len(deps) >= 2:
            for d in deps[1:] + deps[:1]:
                if self.nodes[d].value == n.value:
                    return d
            return deps[1]

        # Preferir dependência cujo valor é preservado exatamente.
        if n.value is not None:
            for d in deps:
                dk = self.nodes[d].kind
                if dk in {"CONST", "ADDR"}:
                    continue
                if self.nodes[d].value == n.value:
                    return d

        # Para operações unárias, só há um dep útil.
        if n.kind in {"NOT", "NEG", "CBW", "CWDE"}:
            return deps[0]

        # Para binárias, por convenção seguir a dependência esquerda/destino.
        # Side inputs aparecem na linha e nas leaves.
        return deps[0]

    def compact_node_line(self, nid: int, include_addr: bool = False, show_side_inputs: bool = True) -> str:
        if nid < 0 or nid >= len(self.nodes):
            return f"bad node {nid}"
        n = self.nodes[nid]
        deps = self.data_deps(nid, include_addr=include_addr)
        p = self.primary_dep(nid, include_addr=include_addr)
        side = [d for d in deps if d != p]
        side_s = ""
        if show_side_inputs and side:
            parts = []
            for d in side[:6]:
                dn = self.nodes[d]
                parts.append(f"#{d}:{dn.kind}={fmt(dn.value)}")
            if len(side) > 6:
                parts.append(f"+{len(side)-6} more")
            side_s = " | side: " + ", ".join(parts)

        ident = ""
        if p is not None and 0 <= p < len(self.nodes) and self.nodes[p].value == n.value:
            ident = " | preserves-primary"

        return (
            f"#{nid} {n.kind:<14} value={fmt(n.value)} "
            f"idx={n.idx} rip={fmt(n.rip)} :: {n.text} | ins={n.ins}"
            f"{ident}{side_s}"
        )

    def explain_chain(self, node_id: int, max_steps: int = 160, include_addr: bool = False) -> str:
        """Uma cadeia principal curta, sem abrir a árvore inteira."""
        lines: list[str] = []
        seen: set[int] = set()
        cur: Optional[int] = node_id
        steps = 0
        while cur is not None:
            if cur in seen:
                lines.append(f"... cycle to #{cur}, stopped")
                break
            if steps >= max_steps:
                lines.append(f"... truncated by chain max_steps={max_steps}")
                break
            if cur < 0 or cur >= len(self.nodes):
                lines.append(f"bad node {cur}")
                break
            seen.add(cur)
            lines.append(self.compact_node_line(cur, include_addr=include_addr))
            cur = self.primary_dep(cur, include_addr=include_addr)
            steps += 1
        return "\n".join(lines)

    def collect_leaves(self, node_id: int, include_addr: bool = False, max_visits: int = 50000) -> tuple[list[int], list[int], bool]:
        """Coleta folhas/inputs sem recursão para aguentar árvores profundas."""
        leaves: set[int] = set()
        consts: set[int] = set()
        seen: set[int] = set()
        stack: list[int] = [node_id]
        truncated = False
        terminal_prefixes = ("INPUT_", "EXTERNAL_", "UNKNOWN_", "OBSERVED_")

        while stack:
            if len(seen) >= max_visits:
                truncated = True
                break

            nid = stack.pop()
            if nid < 0 or nid >= len(self.nodes) or nid in seen:
                continue

            seen.add(nid)
            n = self.nodes[nid]

            if n.kind == "CONST":
                consts.add(nid)
                continue

            if n.kind.startswith(terminal_prefixes):
                leaves.add(nid)
                continue

            deps = self.data_deps(nid, include_addr=include_addr)
            if not deps:
                leaves.add(nid)
                continue

            # Empilha em reverso para preservar uma ordem próxima do DFS antigo.
            for d in reversed(deps):
                if d not in seen:
                    stack.append(d)

        def key(nid: int):
            n = self.nodes[nid]
            return (n.idx if n.idx >= 0 else 10**18, fmt(n.rip), n.kind, nid)

        return sorted(leaves, key=key), sorted(consts, key=key), truncated


    def explain_leaves(self, node_id: int, include_addr: bool = False, max_visits: int = 50000) -> str:
        leaves, consts, truncated = self.collect_leaves(node_id, include_addr=include_addr, max_visits=max_visits)
        lines: list[str] = []
        lines.append("LEAVES / inputs ainda nao fechados")
        lines.append(f"root=#{node_id}")
        lines.append(f"leaf_count={len(leaves)} const_count={len(consts)} truncated={truncated}")
        lines.append("")
        for nid in leaves:
            n = self.nodes[nid]
            lines.append(f"#{nid} {n.kind:<20} value={fmt(n.value)} idx={n.idx} rip={fmt(n.rip)} :: {n.text} | ins={n.ins}")
        if consts:
            lines.append("")
            lines.append("CONSTANTS")
            for nid in consts[:300]:
                n = self.nodes[nid]
                lines.append(f"#{nid} {fmt(n.value)} idx={n.idx} rip={fmt(n.rip)} :: {n.text}")
            if len(consts) > 300:
                lines.append(f"... {len(consts)-300} constants omitted")
        return "\n".join(lines)

    def expr_for(self, node_id: int, max_depth: int = 9, include_addr: bool = False) -> str:
        """Expressão compacta aproximada. Boa para leitura, não para prova formal."""
        seen: set[int] = set()

        def rec(nid: int, depth: int) -> str:
            if nid < 0 or nid >= len(self.nodes):
                return f"bad#{nid}"
            n = self.nodes[nid]
            if depth <= 0:
                return f"#{nid}:{fmt(n.value)}"
            if nid in seen:
                return f"#{nid}:seen"
            seen.add(nid)

            deps = self.data_deps(nid, include_addr=include_addr)
            if n.kind == "CONST":
                return fmt(n.value)
            if n.kind.startswith("INPUT_REG"):
                return f"{n.text.split()[0]}:{fmt(n.value)}"
            if n.kind.startswith("INPUT_SLOT"):
                m = re.search(r"(\[rsp\+0x[0-9A-Fa-f]+\])", n.text)
                name = m.group(1) if m else "slot"
                return f"{name}:{fmt(n.value)}"
            if n.kind.startswith("EXTERNAL"):
                return f"external:{fmt(n.value)}"
            if n.kind.startswith("OBSERVED"):
                return f"observed:{fmt(n.value)}"
            if n.kind.startswith("UNKNOWN"):
                return f"unknown:{fmt(n.value)}"

            # Alias/wrappers.
            if n.kind in {"MOV", "MOVZX", "MOVSX", "MOVSXD", "MEM_READ", "MEM_WRITE"} and deps:
                return rec(deps[0], depth - 1)

            if n.kind == "NOT" and deps:
                return f"~({rec(deps[0], depth - 1)})"
            if n.kind == "NEG" and deps:
                return f"-({rec(deps[0], depth - 1)})"

            op_map = {
                "ADD": "+", "SUB": "-", "AND": "&", "OR": "|", "XOR": "^",
                "SHL": "<<", "SHR": ">>", "SAR": "sar", "IMUL": "*", "IMUL3": "*",
            }
            if n.kind in op_map and len(deps) >= 2:
                return f"({rec(deps[0], depth - 1)} {op_map[n.kind]} {rec(deps[1], depth - 1)})"

            if n.kind.startswith("CMOV") and deps:
                parts = ", ".join(rec(d, depth - 1) for d in deps[:2])
                return f"{n.kind.lower()}({parts})"

            if n.kind.startswith("SET"):
                return f"{n.kind.lower()}(FLAGS):{fmt(n.value)}"

            if deps:
                parts = ", ".join(rec(d, depth - 1) for d in deps[:3])
                return f"{n.kind.lower()}({parts})"
            return f"{n.kind}:{fmt(n.value)}"

        return rec(node_id, max_depth)

    def explain_expr(self, node_id: int, max_depth: int = 9, include_addr: bool = False) -> str:
        if node_id < 0 or node_id >= len(self.nodes):
            return f"bad node {node_id}"
        n = self.nodes[node_id]
        return (
            f"ROOT #{node_id} value={fmt(n.value)} idx={n.idx} rip={fmt(n.rip)}\n"
            f"EXPR depth={max_depth}\n"
            f"{self.expr_for(node_id, max_depth=max_depth, include_addr=include_addr)}"
        )


    def origin_for_reg(self, reg: str) -> Optional[int]:
        nr = norm_reg(reg)
        return None if nr is None else self.reg_origin.get(nr[0])

    def origin_for_addr(self, addr: int) -> Optional[int]:
        return self.mem_origin.get(addr)


def parse_step(idx: int, line: str) -> Optional[Step]:
    raw = line.rstrip("\n")
    if not raw.strip():
        return None
    fields = parse_fields(raw)
    if raw.lstrip().startswith("STEP"):
        rip = parse_int(fields.get("rip"))
        prev = parse_int(fields.get("prev"))
        ins = clean_ins(fields.get("ins", ""))
    elif "|" in raw and "rip=" in raw:
        parts = raw.split("|", 2)
        rip = parse_int(fields.get("rip")) or parse_int(parts[0].strip())
        prev = parse_int(fields.get("prev"))
        ins = clean_ins(parts[1] if len(parts) > 1 else fields.get("ins", ""))
    else:
        return None
    if rip is None:
        return None
    regs: dict[str, int] = {}
    slots: dict[int, int] = {}
    for k, v in fields.items():
        kl = k.lower()
        if kl in REG_BASES:
            val = parse_int(v)
            if val is not None:
                regs[kl] = val
        else:
            sm = SLOT_RE.match(k)
            if sm:
                off = parse_int(sm.group(1))
                val = parse_int(v)
                if off is not None and val is not None:
                    slots[off] = val
    return Step(idx=idx, raw=raw, rip=rip, prev=prev, ins=ins, regs=regs, slots=slots)


def collect_targets(args) -> list[int]:
    vals = []
    for x in args.value or []:
        v = parse_int(x)
        if v is not None:
            vals.append(v)
    return vals


def write_nodes_csv(path: Path, prov: Provenance):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["nid", "kind", "value", "idx", "rip", "ins", "text", "deps"])
        w.writeheader()
        for n in prov.nodes:
            w.writerow({"nid": n.nid, "kind": n.kind, "value": fmt(n.value), "idx": n.idx, "rip": fmt(n.rip), "ins": n.ins, "text": n.text, "deps": " ".join(map(str, n.deps))})


def write_writes_csv(path: Path, writes: list[WriteEvent]):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["idx", "rip", "ins", "dest", "value", "node", "deps"])
        w.writeheader()
        for e in writes:
            w.writerow({"idx": e.idx, "rip": fmt(e.rip), "ins": e.ins, "dest": e.dest, "value": fmt(e.value), "node": e.node, "deps": " ".join(map(str, e.deps))})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("steps_log")
    ap.add_argument("--out-prefix", default="prov")
    ap.add_argument("--value", action="append", help="valor hex a procurar; pode repetir")
    ap.add_argument("--at-rip", help="RIP antes do qual explicar origem")
    ap.add_argument("--explain-reg", action="append", help="registrador para explicar no --at-rip ou final; pode repetir")
    ap.add_argument("--explain-slot", action="append", help="slot s10/sC8/... para explicar no --at-rip; pode repetir")
    ap.add_argument("--explain-addr", action="append", help="endereco absoluto de memoria para explicar; pode repetir")
    ap.add_argument("--max-depth", type=int, default=35)
    ap.add_argument("--max-nodes", type=int, default=400)
    ap.add_argument("--max-lines", type=int, default=0, help="limita linhas lidas; 0 = sem limite")
    ap.add_argument("--start-idx", type=int, default=None, help="começa a processar a partir deste idx/linha STEP")
    ap.add_argument("--end-idx", type=int, default=None, help="para ao passar deste idx/linha STEP")
    ap.add_argument("--start-rip", default=None, help="começa a processar quando este RIP aparecer")
    ap.add_argument("--end-rip", default=None, help="para depois de processar quando este RIP aparecer")
    ap.add_argument("--stop-at-rip", action=argparse.BooleanOptionalAction, default=True,
                    help="com --at-rip, para no primeiro match depois de gerar explain; default=true")
    ap.add_argument("--dump-nodes", action="store_true", help="gera .nodes.csv; pode ficar grande")
    ap.add_argument("--dump-writes", action="store_true", help="gera .writes.csv; pode ficar grande")
    ap.add_argument("--max-hit-lines", type=int, default=20000, help="limite de linhas em .hits.txt")
    ap.add_argument("--chain-max-steps", type=int, default=180, help="max linhas no .chain.txt")
    ap.add_argument("--leaf-max-visits", type=int, default=50000, help="max nós visitados para .leaves.txt")
    ap.add_argument("--expr-depth", type=int, default=9, help="profundidade da expressão compacta")
    ap.add_argument("--include-addr-origin", action="store_true", help="inclui origem de ADDR/RSP nas visões compactas")
    ap.add_argument("--no-compact-views", action="store_true", help="não gera .chain/.leaves/.expr")
    args = ap.parse_args()

    out_prefix = Path(args.out_prefix)
    if out_prefix.parent and str(out_prefix.parent) not in ("", "."):
        out_prefix.parent.mkdir(parents=True, exist_ok=True)

    prov = Provenance()
    targets = collect_targets(args)
    at_rip = parse_int(args.at_rip) if args.at_rip else None
    start_rip = parse_int(args.start_rip) if args.start_rip else None
    end_rip = parse_int(args.end_rip) if args.end_rip else None
    active = start_rip is None and args.start_idx is None
    explanation_blocks: list[str] = []
    chain_roots: list[tuple[str, int]] = []
    hit_lines: list[str] = []
    parsed_steps = 0
    raw_lines = 0
    stopped_reason = ""

    def add_hit(line: str):
        if len(hit_lines) < args.max_hit_lines:
            hit_lines.append(line)
        elif len(hit_lines) == args.max_hit_lines:
            hit_lines.append(f"... hit output truncated at {args.max_hit_lines} lines")

    with Path(args.steps_log).open("r", errors="replace", encoding="utf-8") as f:
        for i, line in enumerate(f):
            raw_lines += 1
            if args.max_lines and raw_lines > args.max_lines:
                stopped_reason = f"max-lines {args.max_lines}"
                break

            st = parse_step(i, line)
            if st is None:
                continue
            parsed_steps += 1

            if not active:
                if args.start_idx is not None and st.idx >= args.start_idx:
                    active = True
                elif start_rip is not None and st.rip == start_rip:
                    active = True
                else:
                    continue

            if args.end_idx is not None and st.idx > args.end_idx:
                stopped_reason = f"end-idx {args.end_idx}"
                break

            # Estado observado ANTES da instrucao.
            prov.sync_observed_state(st)

            # Scan de valor no estado antes da instrucao.
            if targets:
                for val in targets:
                    for r, rv in sorted(prov.reg_value.items()):
                        if rv == val:
                            nid = prov.reg_origin.get(r)
                            add_hit(f"STATE-HIT value={fmt(val)} idx={st.idx} rip={fmt(st.rip)} reg={r} node={nid} ins={st.ins}")
                    rsp = prov.reg_value.get("rsp")
                    if rsp is not None:
                        for off, sv in sorted(st.slots.items()):
                            if sv == val:
                                addr = (rsp + off) & MASK64
                                nid = prov.mem_origin.get(addr)
                                add_hit(f"STATE-HIT value={fmt(val)} idx={st.idx} rip={fmt(st.rip)} slot=s{off:X} addr={fmt(addr)} node={nid} ins={st.ins}")

            # Explica antes de executar a instrucao no RIP alvo.
            if at_rip is not None and st.rip == at_rip:
                explanation_blocks.append(f"EXPLAIN BEFORE idx={st.idx} rip={fmt(st.rip)} ins={st.ins}")
                for reg in args.explain_reg or []:
                    nid = prov.origin_for_reg(reg)
                    explanation_blocks.append(f"\nREG {reg} node={nid}")
                    if nid is not None:
                        chain_roots.append((f"REG {reg} before {fmt(st.rip)}", nid))
                    explanation_blocks.append("NOT FOUND" if nid is None else prov.explain_tree(nid, args.max_depth, args.max_nodes))
                for slot in args.explain_slot or []:
                    sm = SLOT_RE.match(slot)
                    rsp = prov.reg_value.get("rsp")
                    if sm and rsp is not None:
                        off = parse_int(sm.group(1)) or 0
                        addr = (rsp + off) & MASK64
                        nid = prov.origin_for_addr(addr)
                        explanation_blocks.append(f"\nSLOT {slot} addr={fmt(addr)} node={nid}")
                        if nid is not None:
                            chain_roots.append((f"SLOT {slot} addr={fmt(addr)} before {fmt(st.rip)}", nid))
                        explanation_blocks.append("NOT FOUND" if nid is None else prov.explain_tree(nid, args.max_depth, args.max_nodes))
                    else:
                        explanation_blocks.append(f"\nSLOT {slot} invalid or rsp unknown")
                for addr_s in args.explain_addr or []:
                    addr = parse_int(addr_s)
                    nid = None if addr is None else prov.origin_for_addr(addr)
                    explanation_blocks.append(f"\nADDR {addr_s} node={nid}")
                    if nid is not None:
                        chain_roots.append((f"ADDR {addr_s} before {fmt(st.rip)}", nid))
                    explanation_blocks.append("NOT FOUND" if nid is None else prov.explain_tree(nid, args.max_depth, args.max_nodes))

                if args.stop_at_rip:
                    stopped_reason = f"at-rip {fmt(at_rip)}"
                    break

            before_write_count = len(prov.writes)
            prov.process_instruction(st)

            # Hits em writes desta instrucao.
            if targets:
                for e in prov.writes[before_write_count:]:
                    if e.value in targets:
                        add_hit(f"WRITE-HIT value={fmt(e.value)} idx={e.idx} rip={fmt(e.rip)} dest={e.dest} node={e.node} ins={e.ins}")

            # Modo streaming: nao acumula writes a menos que pedido.
            if not args.dump_writes:
                prov.writes.clear()

            if end_rip is not None and st.rip == end_rip:
                stopped_reason = f"end-rip {fmt(end_rip)}"
                break

    # Se nao foi pedido --at-rip, explica no estado final.
    if at_rip is None and (args.explain_reg or args.explain_addr):
        explanation_blocks.append("EXPLAIN AT FINAL STATE")
        for reg in args.explain_reg or []:
            nid = prov.origin_for_reg(reg)
            explanation_blocks.append(f"\nREG {reg} node={nid}")
            if nid is not None:
                chain_roots.append((f"REG {reg} at final state", nid))
            explanation_blocks.append("NOT FOUND" if nid is None else prov.explain_tree(nid, args.max_depth, args.max_nodes))
        for addr_s in args.explain_addr or []:
            addr = parse_int(addr_s)
            nid = None if addr is None else prov.origin_for_addr(addr)
            explanation_blocks.append(f"\nADDR {addr_s} node={nid}")
            if nid is not None:
                chain_roots.append((f"ADDR {addr_s} at final state", nid))
            explanation_blocks.append("NOT FOUND" if nid is None else prov.explain_tree(nid, args.max_depth, args.max_nodes))

    if not args.no_compact_views:
        chain_blocks: list[str] = []
        leaves_blocks: list[str] = []
        expr_blocks: list[str] = []
        if not chain_roots:
            chain_blocks.append("No explicit --explain-* root was requested/found. Use --explain-reg/--explain-slot/--explain-addr.")
            leaves_blocks.append("No explicit --explain-* root was requested/found. Use --explain-reg/--explain-slot/--explain-addr.")
            expr_blocks.append("No explicit --explain-* root was requested/found. Use --explain-reg/--explain-slot/--explain-addr.")
        for label, nid in chain_roots:
            chain_blocks.append(f"=== {label} root=#{nid} ===\n" + prov.explain_chain(
                nid,
                max_steps=args.chain_max_steps,
                include_addr=args.include_addr_origin,
            ))
            leaves_blocks.append(f"=== {label} root=#{nid} ===\n" + prov.explain_leaves(
                nid,
                include_addr=args.include_addr_origin,
                max_visits=args.leaf_max_visits,
            ))
            expr_blocks.append(f"=== {label} root=#{nid} ===\n" + prov.explain_expr(
                nid,
                max_depth=args.expr_depth,
                include_addr=args.include_addr_origin,
            ))
        out_prefix.with_suffix(".chain.txt").write_text("\n\n".join(chain_blocks) + "\n", encoding="utf-8")
        out_prefix.with_suffix(".leaves.txt").write_text("\n\n".join(leaves_blocks) + "\n", encoding="utf-8")
        out_prefix.with_suffix(".expr.txt").write_text("\n\n".join(expr_blocks) + "\n", encoding="utf-8")

    if args.dump_nodes:
        write_nodes_csv(out_prefix.with_suffix(".nodes.csv"), prov)
    if args.dump_writes:
        write_writes_csv(out_prefix.with_suffix(".writes.csv"), prov.writes)

    out_prefix.with_suffix(".hits.txt").write_text("\n".join(hit_lines) + ("\n" if hit_lines else ""), encoding="utf-8")
    out_prefix.with_suffix(".explain.txt").write_text("\n\n".join(explanation_blocks) + ("\n" if explanation_blocks else ""), encoding="utf-8")
    out_prefix.with_suffix(".warnings.txt").write_text("\n".join(prov.warnings) + ("\n" if prov.warnings else ""), encoding="utf-8")
    out_prefix.with_suffix(".summary.txt").write_text(
        f"raw_lines={raw_lines}\n"
        f"parsed_steps={parsed_steps}\n"
        f"nodes={len(prov.nodes)}\n"
        f"writes_kept={len(prov.writes)}\n"
        f"warnings={len(prov.warnings)}\n"
        f"stopped_reason={stopped_reason}\n"
        f"streaming=true\n"
        f"version=v4.1\n"
        f"dump_nodes={args.dump_nodes}\n"
        f"dump_writes={args.dump_writes}\n"
        f"outputs:\n"
        f"  {out_prefix.with_suffix('.hits.txt')}\n"
        f"  {out_prefix.with_suffix('.explain.txt')}\n"
        f"  {out_prefix.with_suffix('.warnings.txt')}\n"
        + (f"  {out_prefix.with_suffix('.chain.txt')}\n" if not args.no_compact_views else "")
        + (f"  {out_prefix.with_suffix('.leaves.txt')}\n" if not args.no_compact_views else "")
        + (f"  {out_prefix.with_suffix('.expr.txt')}\n" if not args.no_compact_views else "")
        + (f"  {out_prefix.with_suffix('.nodes.csv')}\n" if args.dump_nodes else "")
        + (f"  {out_prefix.with_suffix('.writes.csv')}\n" if args.dump_writes else ""),
        encoding="utf-8",
    )

    print(f"raw lines: {raw_lines}")
    print(f"parsed steps: {parsed_steps}")
    print(f"nodes: {len(prov.nodes)}")
    print(f"warnings: {len(prov.warnings)}")
    print(f"stopped: {stopped_reason or 'no'}")
    print(f"wrote {out_prefix.with_suffix('.summary.txt')}")
    print(f"wrote {out_prefix.with_suffix('.hits.txt')}")
    print(f"wrote {out_prefix.with_suffix('.explain.txt')}")
    print(f"wrote {out_prefix.with_suffix('.warnings.txt')}")
    if not args.no_compact_views:
        print(f"wrote {out_prefix.with_suffix('.chain.txt')}")
        print(f"wrote {out_prefix.with_suffix('.leaves.txt')}")
        print(f"wrote {out_prefix.with_suffix('.expr.txt')}")



if __name__ == "__main__":
    main()
