#!/usr/bin/env python3
"""
mba_slice.py

Analisador simbólico para provar que uma expressão MBA que alimenta um sink
(acesso de memória, salto, escrita no state) se reduz a uma constante, e
classificar as dependências do state que participam.

Diferente do trace_provenance_v4_1.py (origem concreta), este script:

  - reconstrói o backward slice dos registradores/memória que alimentam o sink;
  - converte o slice em expressões bitvector com largura correta (8/16/32/64);
  - simplifica com regras algébricas baratas;
  - prova igualdade/constância com Z3 (bitvector, sem e com sensibilidade).

Uso:

  python mba_slice.py steps.log \
      --sink-rip 143284899 \
      --sink-mem "[rsp+rax*1+0x5C8]" \
      --observed-value C0 \
      --out-prefix out/mba/slice_c0

  # análise automática de todos os acessos [rsp+reg+0x5C8] do bloco
  python mba_slice.py steps.log \
      --auto "rsp.*5C8" \
      --block-start 1432847A0 --block-end 143284899 \
      --out-prefix out/mba/auto
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

MASK64 = (1 << 64) - 1
REPORT_META: dict[str, str] = {}


# ---------------------------------------------------------------------------
# Expressões bitvector simbólicas
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BVExpr:
    sym: Optional[str]
    op: Optional[str]
    args: tuple["BVExpr", ...]
    width: int
    value: Optional[int] = None

    def __str__(self) -> str:
        if self.op is None:
            if self.sym is not None:
                return self.sym
            return f"0x{self.value:0{self.width//4}X}" if self.value is not None else "?"
        if self.op == "not":
            return f"~({self.args[0]})"
        if self.op == "neg":
            return f"-({self.args[0]})"
        if self.op == "low32":
            return f"low32({self.args[0]})"
        if self.op == "low16":
            return f"low16({self.args[0]})"
        if self.op == "low8":
            return f"low8({self.args[0]})"
        if len(self.args) == 2:
            return f"({self.args[0]} {self.op} {self.args[1]})"
        return f"{self.op}({', '.join(map(str, self.args))})"


def const_expr(value: int, width: int) -> BVExpr:
    return BVExpr(sym=None, op=None, args=(), width=width, value=value & ((1 << width) - 1))


def sym_expr(name: str, width: int = 64) -> BVExpr:
    return BVExpr(sym=name, op=None, args=(), width=width)


def binop(op: str, a: BVExpr, b: BVExpr) -> BVExpr:
    width = max(a.width, b.width)
    return BVExpr(sym=None, op=op, args=(a, b), width=width)


def uop(op: str, a: BVExpr) -> BVExpr:
    w = a.width
    if op == "low32":
        w = 32
    elif op == "low16":
        w = 16
    elif op == "low8":
        w = 8
    return BVExpr(sym=None, op=op, args=(a,), width=w)


def width_mask(width: int) -> int:
    return (1 << width) - 1


# ---------------------------------------------------------------------------
# Simplificador algébrico
# ---------------------------------------------------------------------------

def simplify(expr: BVExpr, depth: int = 0) -> BVExpr:
    if depth > 60:
        return expr

    if expr.op is None:
        return expr

    if expr.op in ("not", "neg", "low32", "low16", "low8"):
        arg = simplify(expr.args[0], depth + 1)
        w = expr.width
        mask = width_mask(w)
        if arg.op is None and arg.value is not None:
            if expr.op == "not":
                return const_expr((~arg.value) & mask, w)
            if expr.op == "neg":
                return const_expr((-arg.value) & mask, w)
            if expr.op == "low32":
                return const_expr(arg.value & 0xFFFFFFFF, 32)
            if expr.op == "low16":
                return const_expr(arg.value & 0xFFFF, 16)
            if expr.op == "low8":
                return const_expr(arg.value & 0xFF, 8)
        if expr.op == "not" and arg.op == "not":
            return arg.args[0]
        if expr.op in ("low32", "low16", "low8") and arg.op == expr.op:
            return arg
        return BVExpr(sym=None, op=expr.op, args=(arg,), width=w)

    a = simplify(expr.args[0], depth + 1)
    b = simplify(expr.args[1], depth + 1)
    w = expr.width
    mask = width_mask(w)
    op = expr.op

    a_is_c = a.op is None and a.value is not None
    b_is_c = b.op is None and b.value is not None

    if a_is_c and b_is_c:
        av, bv = a.value, b.value
        if op == "add": return const_expr((av + bv) & mask, w)
        if op == "sub": return const_expr((av - bv) & mask, w)
        if op == "and": return const_expr(av & bv, w)
        if op == "or":  return const_expr(av | bv, w)
        if op == "xor": return const_expr(av ^ bv, w)
        if op == "mul": return const_expr((av * bv) & mask, w)
        if op == "shl": return const_expr((av << (bv & 0x3F)) & mask, w)
        if op == "shr": return const_expr((av & mask) >> (bv & 0x3F), w)
        if op == "sar":
            cnt = bv & 0x3F
            signed = av if av < (1 << (w - 1)) else av - (1 << w)
            return const_expr((signed >> cnt) & mask, w)
        if op == "udiv":
            return const_expr((av // bv) if bv else 0, w)

    zero = const_expr(0, w)
    if op == "add":
        if b_is_c and b.value == 0: return a
        if a_is_c and a.value == 0: return b
    if op == "sub":
        if b_is_c and b.value == 0: return a
        if a == b: return zero
    if op == "mul":
        if b_is_c and b.value == 1: return a
        if a_is_c and a.value == 1: return b
        if b_is_c and b.value == 0: return zero
        if a_is_c and a.value == 0: return zero
    if op == "and":
        if b_is_c and b.value == mask: return a
        if a_is_c and a.value == mask: return b
        if b_is_c and b.value == 0: return zero
        if a_is_c and a.value == 0: return zero
        if a == b: return a
    if op == "or":
        if b_is_c and b.value == 0: return a
        if a_is_c and a.value == 0: return b
        if b_is_c and b.value == mask: return const_expr(mask, w)
        if a_is_c and a.value == mask: return const_expr(mask, w)
        if a == b: return a
    if op == "xor":
        if b_is_c and b.value == 0: return a
        if a_is_c and a.value == 0: return b
        if a == b: return zero
    if op == "udiv":
        if b_is_c and b.value == 1: return a

    # C*a + C*b -> C*(a+b) ; C*a - C*b -> C*(a-b)
    if op in ("add", "sub") and a.op == "mul" and b.op == "mul":
        a1, a2 = a.args
        b1, b2 = b.args
        if (a1.op is None and a1.value is not None
                and b1.op is None and b1.value is not None
                and a1.value == b1.value):
            inner = binop("sub" if op == "sub" else "add", a2, b2)
            return simplify(binop("mul", a1, inner), depth + 1)

    # Colapso de constantes em cadeia: (x + C1) + C2 -> x + (C1+C2)
    #                            (x - C1) + C2 -> x + (C2-C1)  etc.
    def split_add_const(e: BVExpr):
        """Se e é (base + K) com K const e base não-const, retorna (base, K)."""
        if e.op is None:
            return None
        if e.op == "add" and e.args[1].op is None and e.args[1].value is not None and not (e.args[0].op is None and e.args[0].value is not None):
            return (e.args[0], e.args[1].value)
        return None

    if op == "add":
        aa = split_add_const(a)
        if aa is not None and b_is_c:
            return simplify(binop("add", aa[0], const_expr((aa[1] + b.value) & mask, w)), depth + 1)
        bb = split_add_const(b)
        if bb is not None and a_is_c:
            return simplify(binop("add", bb[0], const_expr((bb[1] + a.value) & mask, w)), depth + 1)
    if op == "sub":
        aa = split_add_const(a)
        if aa is not None and b_is_c:
            return simplify(binop("add", aa[0], const_expr((aa[1] - b.value) & mask, w)), depth + 1)

    return BVExpr(sym=None, op=op, args=(a, b), width=w)


# ---------------------------------------------------------------------------
# Z3
# ---------------------------------------------------------------------------

def to_z3(expr: BVExpr, z3, symcache: dict):
    w = expr.width
    if expr.op is None:
        if expr.value is not None:
            return z3.BitVecVal(expr.value, w)
        if expr.sym in symcache:
            return symcache[expr.sym]
        s = z3.BitVec(expr.sym, w)
        symcache[expr.sym] = s
        return s
    if expr.op == "not":
        return ~to_z3(expr.args[0], z3, symcache)
    if expr.op == "neg":
        return -to_z3(expr.args[0], z3, symcache)
    if expr.op == "low32":
        a = to_z3(expr.args[0], z3, symcache)
        aw = expr.args[0].width
        if aw <= 32:
            return a if w == 32 else z3.ZeroExt(w - aw, a)
        return z3.Extract(31, 0, a)
    if expr.op == "low16":
        a = to_z3(expr.args[0], z3, symcache)
        aw = expr.args[0].width
        if aw <= 16:
            return a if w == 16 else z3.ZeroExt(w - aw, a)
        return z3.Extract(15, 0, a)
    if expr.op == "low8":
        a = to_z3(expr.args[0], z3, symcache)
        aw = expr.args[0].width
        if aw <= 8:
            return a if w == 8 else z3.ZeroExt(w - aw, a)
        return z3.Extract(7, 0, a)
    if len(expr.args) < 2:
        raise ValueError(f"bad arity for {expr.op}")

    def widen(e: BVExpr, r, tw: int):
        if e.width == tw:
            return r
        if e.width < tw:
            return z3.ZeroExt(tw - e.width, r)
        return r

    a = widen(expr.args[0], to_z3(expr.args[0], z3, symcache), w)
    b = widen(expr.args[1], to_z3(expr.args[1], z3, symcache), w)
    if expr.op == "add": r = a + b
    elif expr.op == "sub": r = a - b
    elif expr.op == "and": r = a & b
    elif expr.op == "or": r = a | b
    elif expr.op == "xor": r = a ^ b
    elif expr.op == "mul": r = a * b
    elif expr.op == "shl": r = a << b
    elif expr.op == "shr": r = z3.LShR(a, b)
    elif expr.op == "sar": r = a >> b
    elif expr.op == "udiv": r = z3.UDiv(a, b)
    else:
        raise ValueError(f"cannot convert op {expr.op}")
    return r


def collect_syms(e: BVExpr, acc: Optional[set] = None) -> set:
    if acc is None:
        acc = set()
    if e.op is None:
        if e.sym:
            acc.add(e.sym)
        return acc
    for a in e.args:
        collect_syms(a, acc)
    return acc


# ---------------------------------------------------------------------------
# Parser de traço
# ---------------------------------------------------------------------------

FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')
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


def parse_int(s: Optional[str]) -> Optional[int]:
    if s is None:
        return None
    s = str(s).strip().strip('"').replace("`", "")
    if not s or "?" in s:
        return None
    neg = s.startswith("-")
    if neg:
        s = s[1:]
    if s.lower().startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9A-Fa-f]+", s):
        return None
    v = int(s, 16)
    if neg:
        v = (-v) & MASK64
    return v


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


def parse_step(idx: int, line: str):
    raw = line.rstrip("\n")
    if not raw.strip():
        return None
    fields = {}
    for m in FIELD_RE.finditer(raw):
        val = m.group("val")
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[m.group("key")] = val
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
    for k, v in fields.items():
        kl = k.lower()
        if kl in REG_BASES:
            val = parse_int(v)
            if val is not None:
                regs[kl] = val
    return {"idx": idx, "rip": rip, "prev": prev, "ins": ins, "regs": regs, "raw": raw}


# ---------------------------------------------------------------------------
# Máquina simbólica
# ---------------------------------------------------------------------------

@dataclass
class Machine:
    regs: dict[str, BVExpr] = field(default_factory=dict)
    reg_conc: dict[str, Optional[int]] = field(default_factory=dict)
    state: dict[int, BVExpr] = field(default_factory=dict)
    state_conc: dict[int, Optional[int]] = field(default_factory=dict)
    scratch: dict[int, BVExpr] = field(default_factory=dict)
    scratch_conc: dict[int, Optional[int]] = field(default_factory=dict)
    rsp_base: int = 0
    state_base_rel: int = 0  # state_base = rsp@in + state_base_rel
    warnings: list[str] = field(default_factory=list)

    def _base(self, r: str) -> str:
        nr = norm_reg(r)
        return r if nr is None else nr[0]

    def _width(self, r: str) -> int:
        nr = norm_reg(r)
        return 64 if nr is None else nr[1]

    def get(self, r: str) -> BVExpr:
        base = self._base(r)
        return self.regs.get(base, sym_expr(f"{base}@in", 64))

    def get_conc(self, r: str) -> Optional[int]:
        return self.reg_conc.get(self._base(r))

    def set(self, r: str, e: BVExpr, conc: Optional[int]):
        base = self._base(r)
        self.regs[base] = e
        self.reg_conc[base] = conc

    def set_partial(self, r: str, e: BVExpr, conc: Optional[int]):
        base = self._base(r)
        width = self._width(r)
        old_e = self.regs.get(base, sym_expr(f"{base}@in", 64))
        old_c = self.reg_conc.get(base)
        mask = width_mask(width)
        new_e = binop("or", binop("and", old_e, const_expr(~mask & MASK64, 64)),
                      uop(f"low{width}", e))
        self.regs[base] = new_e
        if old_c is not None and conc is not None:
            self.reg_conc[base] = (old_c & ~mask) | (conc & mask)
        else:
            self.reg_conc[base] = None

    def state_read(self, off: int, width: int) -> BVExpr:
        e = self.state.get(off)
        if e is None:
            e = sym_expr(f"state[0x{off:X}]", 64)
            self.state[off] = e
        if width == 64:
            return e
        return uop(f"low{width}", e)

    def state_read_conc(self, off: int) -> Optional[int]:
        return self.state_conc.get(off)

    def scratch_read(self, off: int, width: int) -> BVExpr:
        e = self.scratch.get(off)
        if e is None:
            e = sym_expr(f"scratch[0x{off:X}]@entry", 64)
            self.scratch[off] = e
        if width == 64:
            return e
        return uop(f"low{width}", e)

    def scratch_read_conc(self, off: int) -> Optional[int]:
        return self.scratch_conc.get(off)


def reg_write_effect(m: Machine, dest: str, value_e: BVExpr, value_c: Optional[int]):
    nr = norm_reg(dest)
    if nr is None:
        m.warnings.append(f"cannot write reg {dest}")
        return
    width = nr[1]
    if width == 64:
        m.set(dest, value_e, value_c)
    elif width == 32:
        # Escrita em registrador de 32 bits zera a metade alta em x86-64.
        ne = simplify(binop("and", value_e, const_expr(0xFFFFFFFF, 64)))
        nc = None if value_c is None else (value_c & 0xFFFFFFFF)
        m.set(dest, ne, nc)
    else:
        m.set_partial(dest, value_e, value_c)


# ---------------------------------------------------------------------------
# Avaliador de endereço / operando
# ---------------------------------------------------------------------------

def parse_memop(memop: str) -> list[tuple[int, str]]:
    inside = memop[memop.find("[") + 1: memop.rfind("]")]
    expr = inside.replace("-", "+-")
    terms: list[tuple[int, str]] = []
    for t in expr.split("+"):
        t = t.strip()
        if not t:
            continue
        sign = 1
        if t.startswith("-"):
            sign = -1
            t = t[1:].strip()
        terms.append((sign, t))
    return terms


def eval_mem_expr(m: Machine, memop: str) -> tuple[BVExpr, Optional[int]]:
    total_e = const_expr(0, 64)
    total_c = 0
    for sign, t in parse_memop(memop):
        if "*" in t:
            parts = t.split("*")
            if len(parts) != 2:
                m.warnings.append(f"unsupported term {t}")
                return sym_expr(f"unknown({t})", 64), None
            a, b = parts
            if is_reg(a):
                base, scale_s = a, b
            elif is_reg(b):
                base, scale_s = b, a
            else:
                m.warnings.append(f"unsupported scale term {t}")
                return sym_expr(f"unknown({t})", 64), None
            scale = parse_int(scale_s)
            if scale is None or scale < 0:
                m.warnings.append(f"unsupported scale {scale_s}")
                return sym_expr(f"unknown({t})", 64), None
            base_e = m.get(base)
            base_c = m.get_conc(base)
            if scale == 1:
                term_e, term_c = base_e, base_c
            else:
                term_e = binop("mul", base_e, const_expr(scale, 64))
                term_c = None if base_c is None else (base_c * scale) & MASK64
        elif is_reg(t):
            term_e, term_c = m.get(t), m.get_conc(t)
        else:
            imm = parse_int(t)
            if imm is None:
                m.warnings.append(f"unsupported imm {t}")
                return sym_expr(f"unknown({t})", 64), None
            term_e, term_c = const_expr(imm, 64), imm
        if sign < 0:
            term_e = uop("neg", term_e)
            term_c = None if term_c is None else (-term_c) & MASK64
        total_e = binop("add", total_e, term_e)
        if term_c is not None:
            total_c = (total_c + term_c) & MASK64
    return simplify(total_e), total_c


def eval_operand(m: Machine, op: str):
    op = clean_op(op)
    nr = norm_reg(op)
    if nr is not None:
        base, width = nr
        e = m.get(base)
        c = m.get_conc(base)
        if width < 64:
            e = uop(f"low{width}", e)
            if c is not None:
                c &= width_mask(width)
        return e, c
    if op.startswith("[") and op.endswith("]"):
        return eval_mem_expr(m, op)
    imm = parse_int(op)
    if imm is not None:
        return const_expr(imm, 64), imm
    return sym_expr(f"unknown({op})", 64), None


def post_value_for_dest(dest: str, post_regs: Optional[dict[str, int]]) -> Optional[int]:
    if not post_regs:
        return None
    nr = norm_reg(dest)
    if nr is None:
        return None
    base, width = nr
    value = post_regs.get(base)
    if value is None:
        return None
    return value & width_mask(width)


def read_operand(m: Machine, op: str, width: int = 64, concrete_hint: Optional[int] = None):
    op = clean_op(op)
    if not (op.startswith("[") and op.endswith("]")):
        return eval_operand(m, op)

    k = mem_constant_offset(m, op)
    if k is not None:
        if k >= m.state_base_rel:
            off = k - m.state_base_rel
            expr = m.state_read(off, width)
            if concrete_hint is not None:
                m.state_conc[off] = concrete_hint & width_mask(width)
            concrete = m.state_read_conc(off)
            if concrete is not None:
                concrete &= width_mask(width)
            return expr, concrete
        expr = m.scratch_read(k, width)
        if concrete_hint is not None:
            m.scratch_conc[k] = concrete_hint & width_mask(width)
        concrete = m.scratch_read_conc(k)
        if concrete is not None:
            concrete &= width_mask(width)
        return expr, concrete

    addr_expr, _ = eval_mem_expr(m, op)
    expr = sym_expr(f"mem{width}[{addr_expr}]", width)
    concrete = None if concrete_hint is None else (concrete_hint & width_mask(width))
    return expr, concrete


def eval_mem_expr_concrete(memop: str, regs: dict[str, int]) -> Optional[int]:
    total = 0
    for sign, t in parse_memop(memop):
        if "*" in t:
            parts = t.split("*")
            if len(parts) != 2:
                return None
            a, b = parts
            if a in regs:
                base, scale_s = a, b
            elif b in regs:
                base, scale_s = b, a
            else:
                return None
            scale = parse_int(scale_s)
            if scale is None:
                return None
            term = (regs[base] * scale) & MASK64
        elif t in regs:
            term = regs[t] & MASK64
        else:
            imm = parse_int(t)
            if imm is None:
                return None
            term = imm
        if sign < 0:
            term = (-term) & MASK64
        total = (total + term) & MASK64
    return total


def rename_symbol(expr: BVExpr, old_name: str, new_name: str) -> BVExpr:
    if expr.op is None:
        if expr.sym == old_name:
            return sym_expr(new_name, expr.width)
        return expr
    return BVExpr(
        sym=None,
        op=expr.op,
        args=tuple(rename_symbol(arg, old_name, new_name) for arg in expr.args),
        width=expr.width,
        value=expr.value,
    )


def infer_state_index_expr(m: Machine, memop: str, state_base_rel: int) -> tuple[BVExpr, Optional[int], bool]:
    total_e = const_expr(0, 64)
    total_c = 0
    saw_rsp = False

    for sign, t in parse_memop(memop):
        if t == "rsp" and sign == 1 and not saw_rsp:
            saw_rsp = True
            continue

        if "*" in t:
            parts = t.split("*")
            if len(parts) != 2:
                return sym_expr("unknown_state_index", 64), None, False
            a, b = parts
            if is_reg(a):
                base, scale_s = a, b
            elif is_reg(b):
                base, scale_s = b, a
            else:
                return sym_expr("unknown_state_index", 64), None, False
            scale = parse_int(scale_s)
            if scale is None:
                return sym_expr("unknown_state_index", 64), None, False
            term_e = binop("mul", m.get(base), const_expr(scale, 64))
            base_c = m.get_conc(base)
            term_c = None if base_c is None else (base_c * scale) & MASK64
        elif is_reg(t):
            term_e, term_c = m.get(t), m.get_conc(t)
        else:
            imm = parse_int(t)
            if imm is None:
                return sym_expr("unknown_state_index", 64), None, False
            term_e, term_c = const_expr(imm, 64), imm

        if sign < 0:
            term_e = uop("neg", term_e)
            term_c = None if term_c is None else (-term_c) & MASK64

        total_e = simplify(binop("add", total_e, term_e))
        if term_c is not None:
            total_c = (total_c + term_c) & MASK64
        else:
            total_c = None

    if not saw_rsp:
        return sym_expr("non_state_address", 64), None, False

    total_e = simplify(binop("sub", total_e, const_expr(state_base_rel, 64)))
    if total_c is not None:
        total_c = (total_c - state_base_rel) & MASK64
    return total_e, total_c, True


def mem_constant_offset(m: Machine, memop: str) -> Optional[int]:
    """Se a expressão de memória é (rsp@in + K) com K const, retorna K.
    Se é constante absoluta, retorna None (não é relativo ao rsp)."""
    e = eval_mem_expr(m, memop)[0]
    e = simplify(e)
    if e.op is None and e.sym == "rsp@in":
        return 0
    if e.op == "add":
        a, b = e.args
        for side in (a, b):
            if side.op is None and side.sym == "rsp@in":
                other = b if side is a else a
                if other.op is None and other.value is not None:
                    return other.value & MASK64
    return None


def state_off_from_mem(m: Machine, memop: str) -> Optional[int]:
    """Converte [rsp+K] em offset do state (K - state_base_rel), ou None se scratch."""
    k = mem_constant_offset(m, memop)
    if k is None:
        return None
    off = (k - m.state_base_rel) & MASK64
    if k < m.state_base_rel:
        return None  # scratch (abaixo do state_base)
    return off


# ---------------------------------------------------------------------------
# Interpretador
# ---------------------------------------------------------------------------

def process_instruction(m: Machine, ins: str, post_regs: Optional[dict[str, int]] = None):
    if not ins:
        return
    mm = re.match(r"([a-zA-Z][a-zA-Z0-9]*)\s*(.*)$", ins)
    if not mm:
        m.warnings.append(f"cannot parse ins {ins}")
        return
    mnem = mm.group(1).lower()
    ops_raw = split_operands(mm.group(2))
    ops = [clean_op(x) for x in ops_raw if x.strip()]

    if mnem in {"mov", "movzx", "movsxd", "movsx", "lea"} and len(ops) == 2:
        dest = ops[0]
        src = ops[1]
        nr_dest = norm_reg(dest)
        if nr_dest is not None and nr_dest[0] == "rsp":
            return
        if dest.startswith("[") and dest.endswith("]"):
            k = mem_constant_offset(m, dest)
            if mnem == "lea" and src.startswith("[") and src.endswith("]"):
                e, c = eval_mem_expr(m, src)
            else:
                dest_width = nr_dest[1] if nr_dest is not None else 64
                concrete_hint = post_value_for_dest(dest, post_regs) if src.startswith("[") and src.endswith("]") else None
                e, c = read_operand(m, src, width=dest_width, concrete_hint=concrete_hint)
            if k is not None:
                if k >= m.state_base_rel:
                    off = k - m.state_base_rel
                    m.state[off] = e
                    m.state_conc[off] = c
                else:
                    m.scratch[k] = e
                    m.scratch_conc[k] = c
            return
        if mnem == "lea":
            if src.startswith("[") and src.endswith("]"):
                e, c = eval_mem_expr(m, src)
            else:
                e, c = eval_operand(m, src)
        else:
            if src.startswith("[") and src.endswith("]"):
                dest_width = nr_dest[1] if nr_dest is not None else 64
                concrete_hint = post_value_for_dest(dest, post_regs)
                e, c = read_operand(m, src, width=dest_width, concrete_hint=concrete_hint)
            else:
                e, c = eval_operand(m, src)
        reg_write_effect(m, dest, e, c)
        return

    # rsp não muda durante o slice (rsp@in já é o valor final do bloco)
    if mnem in {"push", "pop"}:
        return

    if mnem in {"not", "neg"} and len(ops) == 1:
        if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
            return
        e, c = eval_operand(m, ops[0])
        nr = norm_reg(ops[0])
        width = 64 if nr is None else nr[1]
        mask = width_mask(width)
        if mnem == "not":
            ne = uop("not", e if e.width == width else uop(f"low{width}", e))
            nc = None if c is None else (~c) & mask
        else:
            ne = uop("neg", e)
            nc = None if c is None else (-c) & mask
        reg_write_effect(m, ops[0], ne, nc)
        return

    if mnem in {"inc", "dec"} and len(ops) == 1:
        if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
            return
        e, c = eval_operand(m, ops[0])
        ne = binop("add" if mnem == "inc" else "sub", e, const_expr(1, 64))
        nc = None if c is None else ((c + 1) if mnem == "inc" else (c - 1)) & MASK64
        reg_write_effect(m, ops[0], simplify(ne), nc)
        return

    if mnem in {"add", "sub", "and", "or", "xor"} and len(ops) == 2:
        if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
            return
        if mnem == "xor" and ops[0] == ops[1] and is_reg(ops[0]):
            reg_write_effect(m, ops[0], const_expr(0, 64), 0)
            return
        a_e, a_c = eval_operand(m, ops[0])
        b_e, b_c = eval_operand(m, ops[1])
        ne = simplify(binop(mnem, a_e, b_e))
        if a_c is not None and b_c is not None:
            nc = {"add": (a_c + b_c), "sub": (a_c - b_c),
                  "and": a_c & b_c, "or": a_c | b_c, "xor": a_c ^ b_c}[mnem] & MASK64
        else:
            nc = None
        reg_write_effect(m, ops[0], ne, nc)
        return

    if mnem in {"shl", "shr", "sar"} and len(ops) == 2:
        if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
            return
        a_e, a_c = eval_operand(m, ops[0])
        b_e, b_c = eval_operand(m, ops[1])
        ne = simplify(binop(mnem, a_e, b_e))
        if a_c is not None and b_c is not None:
            cnt = b_c & 0x3F
            if mnem == "shl":
                nc = (a_c << cnt) & MASK64
            elif mnem == "shr":
                nc = (a_c & MASK64) >> cnt
            else:
                signed = a_c if a_c < (1 << 63) else a_c - (1 << 64)
                nc = (signed >> cnt) & MASK64
        else:
            nc = None
        reg_write_effect(m, ops[0], ne, nc)
        return

    if mnem == "imul":
        if len(ops) == 2:
            if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
                return
            a_e, a_c = eval_operand(m, ops[0])
            b_e, b_c = eval_operand(m, ops[1])
            ne = simplify(binop("mul", a_e, b_e))
            nc = None if a_c is None or b_c is None else (a_c * b_c) & MASK64
            reg_write_effect(m, ops[0], ne, nc)
            return
        if len(ops) == 3:
            if norm_reg(ops[0]) is not None and norm_reg(ops[0])[0] == "rsp":
                return
            b_e, b_c = eval_operand(m, ops[1])
            c_e, c_c = eval_operand(m, ops[2])
            ne = simplify(binop("mul", b_e, c_e))
            nc = None if b_c is None or c_c is None else (b_c * c_c) & MASK64
            reg_write_effect(m, ops[0], ne, nc)
            return

    if mnem in {"adc", "sbb", "rcl", "rcr", "mul", "div", "idiv", "rol", "ror", "cwde", "cbw", "cdqe", "cqo", "movzx16"}:
        m.warnings.append(f"unsupported {mnem} in slice: {ins}")
        return

    if mnem.startswith("cmov") and len(ops) == 2:
        a_e, a_c = eval_operand(m, ops[0])
        b_e, b_c = eval_operand(m, ops[1])
        if a_c == b_c:
            reg_write_effect(m, ops[0], b_e, b_c)
        else:
            reg_write_effect(m, ops[0], a_e, a_c)
        return

    if mnem in {"test", "cmp", "bt", "clc", "stc", "cmc", "nop", "jmp", "call", "ret",
                "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl",
                "jle", "js", "jns", "jo", "jno", "jnb", "jna", "jnbe", "jnl", "jnle",
                "jp", "jnp", "pushfq", "popfq", "stc", "std", "cld", "clc"}:
        return

    m.warnings.append(f"unsupported semantic ins: {ins}")


# ---------------------------------------------------------------------------
# Pipeline principal
# ---------------------------------------------------------------------------

def load_steps(path: str, max_lines: int = 0) -> list[dict]:
    steps: list[dict] = []
    with open(path, "r", errors="replace", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if max_lines and i >= max_lines:
                break
            st = parse_step(i, line)
            if st is not None:
                steps.append(st)
    return steps


def find_sink_idx(steps: list[dict], sink_rip: int, occurrence: int = 1) -> int:
    occ = 0
    for i, st in enumerate(steps):
        if st["rip"] == sink_rip:
            occ += 1
            if occ == occurrence:
                return i
    return -1


def mem_accesses_in_block(steps: list[dict], start_rip: int, end_rip: int, pattern: Optional[str] = None):
    """Acha acessos de memória [rsp...] dentro do bloco. Retorna lista de steps."""
    out: list[dict] = []
    for st in steps:
        if st["rip"] < start_rip or st["rip"] > end_rip:
            continue
        ins = st["ins"]
        if not re.search(r"\[.*\]", ins):
            continue
        if pattern and not re.search(pattern, ins, re.IGNORECASE):
            continue
        out.append(st)
    return out


def analyze_sink(steps, sink_idx, sink_regs, sink_mem, observed_value, use_z3, window, state_base_rel):
    sink_step = steps[sink_idx]
    m = Machine()
    m.state_base_rel = state_base_rel
    rsp_c = sink_step["regs"].get("rsp")
    if rsp_c is not None:
        m.rsp_base = rsp_c
        m.set("rsp", sym_expr("rsp@in", 64), rsp_c)
    else:
        m.set("rsp", sym_expr("rsp@in", 64), None)

    applied = 0
    lo = max(0, sink_idx - window)
    for pos in range(lo, sink_idx):
        st = steps[pos]
        post_regs = steps[pos + 1]["regs"] if pos + 1 < len(steps) else None
        process_instruction(m, st["ins"], post_regs=post_regs)
        applied += 1

    trace_conc = None
    if sink_mem:
        e, c = eval_mem_expr(m, sink_mem)
        sink_expr = e
        sink_conc = c
        sink_label = sink_mem
        trace_conc = eval_mem_expr_concrete(sink_mem, sink_step["regs"])
    else:
        e = m.get(sink_regs[0])
        sink_expr = e
        sink_conc = m.get_conc(sink_regs[0])
        sink_label = sink_regs[0]
        trace_conc = sink_step["regs"].get(sink_regs[0])

    address_expr = simplify(sink_expr)
    address_conc = sink_conc

    index_expr = address_expr
    index_conc = address_conc
    if sink_mem:
        index_expr, index_conc, _ = infer_state_index_expr(m, sink_mem, state_base_rel)

    prove_expr = uop("low32", index_expr) if sink_mem else index_expr
    prove_expr = simplify(prove_expr)
    if sink_mem:
        is_const = prove_expr.op is None and prove_expr.value is not None
        result_const = prove_expr.value if is_const else None
    else:
        is_const = prove_expr.op is None and prove_expr.value is not None
        result_const = prove_expr.value if is_const else None

    syms = collect_syms(index_expr)
    state_inputs = sorted(s for s in syms if s.startswith("state["))
    scratch_inputs = sorted(s for s in syms if s.startswith("scratch["))
    dynamic_terms = sorted(s for s in syms if s.startswith("unknown("))
    external_inputs = sorted(
        s for s in syms
        if s.startswith(("r", "@in")) and not s.startswith(("unknown(", "scratch["))
    )

    if trace_conc is None or address_conc is None:
        replay_status = "UNVERIFIED"
    elif trace_conc == address_conc:
        replay_status = "MATCH"
    else:
        replay_status = "MISMATCH"
    replay_ok = (replay_status == "MATCH")

    if replay_status == "MISMATCH":
        classification = "INVALID_MODEL"
        is_const = False
        result_const = None
    elif replay_status == "UNVERIFIED":
        classification = "UNVERIFIED_MODEL"
    elif is_const:
        classification = "FIXED_STATE_READ" if sink_mem else "FIXED_CONSTANT"
    elif state_inputs:
        classification = "STATE_DEPENDENT_UNPROVEN"
    elif scratch_inputs:
        classification = "SCRATCH_DEPENDENT_UNPROVEN"
    elif dynamic_terms:
        classification = "DYNAMIC_UNKNOWN"
    else:
        classification = "EXTERNAL_DEPENDENT"

    z3_ok = False
    z3_constancy = None
    z3_reason = None
    z3_timeout_ms = 60000 if sink_mem else 5000
    z3_expr_chars_before = 0
    z3_expr_chars_after = 0
    unknown_dependencies: list[str] = []
    if use_z3 and replay_ok:
        try:
            import z3 as _z3
            prove_target = prove_expr
            zr = to_z3(prove_target, _z3, {})
            z3_expr_chars_before = len(str(zr))
            zr = _z3.simplify(zr)
            z3_expr_chars_after = len(str(zr))
            target = observed_value if observed_value is not None else index_conc
            if target is not None:
                s = _z3.Solver()
                s.set(timeout=z3_timeout_ms)
                s.add(zr != _z3.BitVecVal(target & width_mask(prove_target.width), prove_target.width))
                res = s.check()
                if res == _z3.unsat:
                    z3_constancy = "Z3_UNSAT"
                    is_const = True
                    result_const = target
                    classification = "FIXED_STATE_READ" if sink_mem else "FIXED_CONSTANT"
                    z3_ok = True
                elif res == _z3.sat:
                    z3_constancy = "Z3_SAT_NOT_CONST"
                    z3_ok = True
                else:
                    z3_constancy = "Z3_UNKNOWN"
                z3_reason = s.reason_unknown() if res == _z3.unknown else None
        except Exception as e:
            z3_constancy = f"Z3_ERROR({e})"

    canceled: list[str] = []
    real: list[str] = []
    z3_sens = None
    if use_z3 and replay_ok and (state_inputs or scratch_inputs):
        try:
            import z3 as _z3
            for s in state_inputs + scratch_inputs:
                symcache = {}
                zr = to_z3(prove_expr, _z3, symcache)
                zr = _z3.simplify(zr)
                renamed = rename_symbol(prove_expr, s, f"{s}#2")
                zr2 = to_z3(renamed, _z3, {})
                zr2 = _z3.simplify(zr2)
                sl = _z3.Solver()
                sl.set(timeout=z3_timeout_ms)
                sl.add(zr != zr2)
                res = sl.check()
                if res == _z3.unsat:
                    canceled.append(s)
                elif res == _z3.sat:
                    real.append(s)
                else:
                    unknown_dependencies.append(s)
            z3_sens = True
        except Exception as e:
            z3_sens = f"Z3_ERROR({e})"
            canceled = []
            real = []
            unknown_dependencies = state_inputs + scratch_inputs

    if replay_ok and not z3_sens and not canceled and not real and not unknown_dependencies:
        if is_const and (state_inputs or scratch_inputs):
            canceled = list(state_inputs)
            real = []

    if replay_status == "MISMATCH":
        proof = "SKIPPED"
    else:
        proof = "Z3_UNSAT" if z3_constancy == "Z3_UNSAT" else (
            "SIMPLIFIER" if (is_const and z3_constancy is None) else (
                "Z3_SENSITIVITY" if z3_sens is True and not real and not unknown_dependencies else (
                    z3_constancy or "EMPTY"
                )
            )
        )

    # estado[off] acessado pelo sink (se índice const e replay consistente)
    observed_state_target = None
    proven_state_target = None
    if replay_ok and sink_mem and observed_value is not None:
        observed_state_target = f"state[0x{observed_value:X}]"
    if replay_ok and sink_mem and z3_constancy == "Z3_UNSAT" and result_const is not None:
        proven_state_target = f"state[0x{result_const:X}]"

    return {
        "sink_idx": sink_idx,
        "sink_rip": sink_step["rip"],
        "sink_ins": sink_step["ins"],
        "sink_label": sink_label,
        "address_expr": str(address_expr),
        "address_expr_raw": str(sink_expr),
        "index_expr": str(index_expr) if index_expr is not None else "-",
        "index_expr_simplified": str(simplify(index_expr)) if index_expr is not None else "-",
        "address_conc": address_conc,
        "trace_conc": trace_conc,
        "index_conc": index_conc,
        "replay_status": replay_status,
        "observed_value": observed_value,
        "result_const": result_const,
        "observed_state_target": observed_state_target,
        "proven_state_target": proven_state_target,
        "is_const": is_const,
        "classification": classification,
        "state_inputs": state_inputs,
        "scratch_inputs": scratch_inputs,
        "external_inputs": external_inputs,
        "dynamic_terms": dynamic_terms,
        "canceled": canceled,
        "real": real,
        "unknown_dependencies": unknown_dependencies,
        "proof": proof,
        "z3_constancy": z3_constancy,
        "z3_reason": z3_reason,
        "z3_timeout_ms": z3_timeout_ms,
        "z3_expr_chars_before": z3_expr_chars_before,
        "z3_expr_chars_after": z3_expr_chars_after,
        "slice_len": applied,
        "z3_ok": z3_ok,
    }


def fmt_report(r: dict) -> str:
    s = "MBA_SLICE\n"
    if REPORT_META:
        for k in ("tool_version", "tool_sha256", "trace_sha256", "command_line"):
            if k in REPORT_META:
                s += f"{k}={REPORT_META[k]}\n"
    s += f"sink_rip={r['sink_rip']:016X}\n"
    s += f"sink=\"{r['sink_ins']}\"\n"
    s += f"sink_label={r['sink_label']}\n"
    s += f"slice_instructions={r['slice_len']}\n"
    s += f"classification={r['classification']}\n"
    s += f"address_expr={r['address_expr_raw']}\n"
    s += f"address_expr_simplified={r['address_expr']}\n"
    s += f"index_expr={r['index_expr']}\n"
    s += f"index_expr_simplified={r['index_expr_simplified']}\n"
    s += f"address_conc={fmt(r['address_conc'])}\n"
    s += f"trace_conc={fmt(r['trace_conc'])}\n"
    s += f"concrete_replay={r['replay_status']}\n"
    s += f"result_const={fmt(r['result_const']) if r['result_const'] is not None else 'DYNAMIC'}\n"
    s += f"observed_state_target={r['observed_state_target'] or '-'}\n"
    s += f"proven_state_target={r['proven_state_target'] or '-'}\n"
    s += f"state_inputs={','.join(r['state_inputs']) or '-'}\n"
    s += f"scratch_inputs={','.join(r['scratch_inputs']) or '-'}\n"
    s += f"external_inputs={','.join(r['external_inputs']) or '-'}\n"
    s += f"canceled_dependencies={','.join(r['canceled']) or '-'}\n"
    s += f"real_dependencies={','.join(r['real']) or '-'}\n"
    s += f"unknown_dependencies={','.join(r['unknown_dependencies']) or '-'}\n"
    s += f"z3_constancy={r['z3_constancy'] or '-'}\n"
    s += f"z3_reason={r['z3_reason'] or '-'}\n"
    s += f"z3_timeout_ms={r['z3_timeout_ms']}\n"
    s += f"z3_expr_chars_before={r['z3_expr_chars_before']}\n"
    s += f"z3_expr_chars_after={r['z3_expr_chars_after']}\n"
    s += f"proof={r['proof']}\n"
    return s


def main():
    global REPORT_META
    ap = argparse.ArgumentParser()
    ap.add_argument("steps_log")
    ap.add_argument("--out-prefix", default="out/mba/slice")
    ap.add_argument("--sink-rip", help="RIP do sink (hex)")
    ap.add_argument("--sink-rip-occurrence", type=int, default=1)
    ap.add_argument("--sink-reg", action="append", default=None)
    ap.add_argument("--sink-mem", help="memop do sink, ex.: [rsp+rax*1+0x5C8]")
    ap.add_argument("--observed-value", help="valor concreto esperado (hex)")
    ap.add_argument("--slice-window", type=int, default=600)
    ap.add_argument("--state-base-rel", type=lambda s: int(s, 16), default=0x5C8,
                    help="state_base = rsp@in + este offset (default 0x5C8)")
    ap.add_argument("--auto", help="padrão regex para achar acessos de memória (modo batch)")
    ap.add_argument("--block-start", help="RIP início do bloco (hex)")
    ap.add_argument("--block-end", help="RIP fim do bloco (hex)")
    ap.add_argument("--no-z3", action="store_true")
    ap.add_argument("--max-lines", type=int, default=0)
    args = ap.parse_args()

    out_prefix = Path(args.out_prefix)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)

    trace_path = Path(args.steps_log)
    trace_sha256 = hashlib.sha256(trace_path.read_bytes()).hexdigest()
    tool_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    REPORT_META = {
        "tool_version": "v5",
        "tool_sha256": tool_sha256,
        "trace_sha256": trace_sha256,
        "command_line": " ".join(sys.argv),
    }

    steps = load_steps(args.steps_log, args.max_lines)
    print(f"loaded {len(steps)} steps")

    reports: list[str] = []

    if args.auto:
        start = parse_int(args.block_start)
        end = parse_int(args.block_end)
        if start is None or end is None:
            print("--auto requires --block-start and --block-end")
            return
        accesses = mem_accesses_in_block(steps, start, end, args.auto)
        # dedupe por (rip, ins)
        seen = set()
        uniq = []
        for st in accesses:
            key = (st["rip"], st["ins"])
            if key not in seen:
                seen.add(key)
                uniq.append(st)
        print(f"found {len(uniq)} unique mem accesses matching '{args.auto}'")
        for i, st in enumerate(uniq):
            sink_idx = steps.index(st)
            mem = None
            mm = re.search(r"\[[^\]]*\]", st["ins"])
            if mm:
                mem = mm.group(0)
            r = analyze_sink(steps, sink_idx, [], mem, None, not args.no_z3, args.slice_window, args.state_base_rel)
            reports.append(fmt_report(r))
    elif args.sink_rip:
        sink_rip = parse_int(args.sink_rip)
        sink_idx = find_sink_idx(steps, sink_rip, args.sink_rip_occurrence)
        if sink_idx < 0:
            print(f"sink rip {args.sink_rip} not found")
            return
        sink_step = steps[sink_idx]
        mem = args.sink_mem
        regs = args.sink_reg or []
        if not mem and not regs:
            mm = re.search(r"\[[^\]]*\]", sink_step["ins"])
            if mm:
                mem = mm.group(0)
                regs = []
        observed = parse_int(args.observed_value)
        r = analyze_sink(steps, sink_idx, regs, mem, observed, not args.no_z3, args.slice_window, args.state_base_rel)
        reports.append(fmt_report(r))
    else:
        print("use --sink-rip (com --sink-mem/--sink-reg) ou --auto (com --block-start/--block-end)")
        return

    (out_prefix.with_suffix(".mbaslice.txt")).write_text("\n".join(reports) + "\n", encoding="utf-8")
    (out_prefix.with_suffix(".summary.txt")).write_text("\n".join(reports) + "\n", encoding="utf-8")
    print("\n".join(reports[:5]))
    if len(reports) > 5:
        print(f"... {len(reports)-5} more reports in {out_prefix.with_suffix('.mbaslice.txt')}")
    print(f"wrote {out_prefix.with_suffix('.mbaslice.txt')}")


if __name__ == "__main__":
    main()
