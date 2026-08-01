#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
deobfuscate_trace.py  v4

Gera um log desofuscado tipo steps_full.log aplicando macros ONDE PROVAVEL POR VALOR,
em todo o trace (nao so na cadeia D449):
  - BYTE_ROTATE: run de bit-manip em que um reg termina == rol64/ror64(valor inicial, 8)
  - BITWISE_COPY: mov/not/and/not/and/not/add -> copy (por assinatura + validacao por valor)
  - ARITH macros: runs de aritmetica pura (imul/add/sub/inc/dec/neg...) cujo net-effect
    sobre 1 reg e uma transformacao reconhecida e validada por valor:
      ADD_CONST / MUL_CONST / NOT / SHL_CONST / SHR_CONST / ZERO / IDENT / NEG
  - CALL_RET_OPAQUE_JUMP: call->ret imediato + jcc curto + nop + jmp real
    -> edge direta (nao cria frame falso)
  - normalizacoes: lea=ADDR, test rX,0x00=OPAQUE, jcc=CONTROL

Streaming com lookahead de 1 linha para obter o pos-run.
Saidas: out\\deobf\\steps_deobf.log, out\\deobf\\deobf_stats.md
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

MASK64 = (1 << 64) - 1
FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')
REGS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
BIT_MANIP = {"shl", "shr", "sar", "rol", "ror", "not", "and", "or", "xor",
             "mov", "movzx", "movsx", "movsxd", "lea", "neg"}
ARITH_EXTRA = {"imul", "mul", "add", "sub", "adc", "sbb", "inc", "dec"}
CTRL_MNEMS = {"call", "ret", "jmp", "nop", "jcc"}


def pint(s):
    if not s:
        return None
    s = str(s).strip()
    try:
        return int(s, 16) & MASK64
    except ValueError:
        return None


def parse_fields(line):
    f = {}
    for m in FIELD_RE.finditer(line):
        v = m.group("val")
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        f[m.group("key")] = v
    return f


def mnem_of(ins):
    m = re.match(r"([a-zA-Z][a-zA-Z0-9]*)", ins)
    return m.group(1).lower() if m else ""


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64


def ror(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64


def normalize_ins(ins):
    m = mnem_of(ins)
    if m == "lea":
        return ins + "  ; ADDR(nao-read)"
    if m == "test" and ", 0x0" in ins:
        return ins + "  ; OPAQUE"
    if m.startswith("j"):
        return ins + "  ; CONTROL"
    return ins


def keep_fields(fld):
    return {k: v for k, v in fld.items()
            if k in REGS + ["s10", "sC8", "sD0", "sD8", "sF0", "s118", "s138", "s178",
                            "s1C8", "s1F8", "s230", "s238", "s280", "s290", "s298",
                            "s2A0", "s2A8", "s2E8", "s430", "s520", "s528", "s548",
                            "s640", "s660"]}


def classify_transform(old, new):
    """retorna (macro_name, params) se new eh transformacao reconhecida de old, senao None."""
    if old is None or new is None:
        return None
    if old == new:
        return ("IDENT", "")
    if new == (~old) & MASK64:
        return ("NOT", "")
    if new == (MASK64 - old) & MASK64:
        return ("NEG", "")
    if new == rol(old, 8):
        return ("BYTE_ROTATE", "rol64 8")
    if new == ror(old, 8):
        return ("BYTE_ROTATE", "ror64 8")
    if new == 0 and old != 0:
        return ("ZERO", "")
    d = (new - old) & MASK64
    if d != 0 and d < (1 << 63):
        return ("ADD_CONST", f"0x{d:x}")
    negd = (old - new) & MASK64
    if negd != 0 and negd < (1 << 63) and old != 0:
        return ("SUB_CONST", f"0x{negd:x}")
    if old != 0 and old & 1:
        c = (new * pow(old, -1, 1 << 64)) & MASK64
        if ((c * old) & MASK64) == new:
            return ("MUL_CONST", f"0x{c:x}")
    for k in range(1, 64):
        if k != 8 and new == (old << k) & MASK64:
            return ("SHL_CONST", f"{k}")
        if k != 8 and new == old >> k:
            return ("SHR_CONST", f"{k}")
    return None


# mecanismo necessario para cada transform (subconjunto de mnemonicos do run)
MECH = {
    "ADD_CONST": {"add", "lea", "sub", "inc", "dec"},
    "SUB_CONST": {"add", "lea", "sub", "inc", "dec"},
    "MUL_CONST": {"imul", "mul", "shl"},
    "SHL_CONST": {"shl", "add"},
    "SHR_CONST": {"shr", "sar"},
    "ZERO": {"xor", "and", "sub"},
    "NOT": {"not", "xor"},
    "NEG": {"neg", "xor", "sub"},
    "BYTE_ROTATE": {"shl", "shr", "ror", "rol", "mov", "not", "and", "or", "xor"},
}


class Deobf:
    def __init__(self):
        self.out = []
        self.orig = 0
        self.emit = 0
        self.macros = {}
        self.rot_run = []  # run de BIT_MANIP: [(fld, ins)]
        self.arith_run = []  # run de ARITH_EXTRA: [(fld, ins)]
        self.ctrl_run = []  # run de controle (call/ret/jcc/jmp/nop): [(fld, ins)]

    def emit_line(self, fld, ins, macro=None):
        if macro:
            self.out.append(f"STEP_MACRO ins=\"{macro}\" " +
                            " ".join(f"{k}={v}" for k, v in keep_fields(fld).items()))
            self.macros[macro] = self.macros.get(macro, 0) + 1
        else:
            fields_s = " ".join(f"{k}={v}" for k, v in keep_fields(fld).items())
            self.out.append(f"STEP rip={fld.get('rip','')} ins=\"{normalize_ins(ins)}\" {fields_s}")
        self.emit += 1

    def flush_rot_run(self, post_fld):
        run = self.rot_run
        self.rot_run = []
        if not run:
            return
        first = run[0][0]
        rotated = None
        for reg in REGS:
            start = pint(first.get(reg))
            end = pint(post_fld.get(reg)) if post_fld else pint(run[-1][0].get(reg))
            if start is None or end is None:
                continue
            if end == rol(start, 8):
                rotated = f"BYTE_ROTATE rol64({reg}, 8)"
                break
            if end == ror(start, 8):
                rotated = f"BYTE_ROTATE ror64({reg}, 8)"
                break
        if rotated is not None and len(run) >= 3:
            self.emit_line(first, "", macro=rotated)
            return
        bwc = self._detect_bwc(run)
        if bwc:
            self.emit_line(run[0][0], "", macro=f"BITWISE_COPY {bwc[0]} -> {bwc[1]}")
            return
        for fld, ins in run:
            self.emit_line(fld, ins)

    def flush_arith_run(self, post_fld):
        run = self.arith_run
        self.arith_run = []
        if len(run) < 2:
            for fld, ins in run:
                self.emit_line(fld, ins)
            return
        first = run[0][0]
        post = post_fld if post_fld else run[-1][0]
        # net-effect sobre 1 reg, demais IDENT
        changed = []
        for reg in REGS:
            if pint(first.get(reg)) != pint(post.get(reg)):
                changed.append(reg)
        if len(changed) == 1:
            reg = changed[0]
            old = pint(first.get(reg))
            new = pint(post.get(reg))
            t = classify_transform(old, new)
            if t and t[0] not in ("IDENT",):
                name, param = t
                # valida mecanismo: todos os mnemonics do run suportam o transform
                mnems = {mnem_of(x[1]) for x in run}
                if mnems <= MECH[name]:
                    macro = f"{name} {reg} {param}".strip()
                    self.emit_line(first, "", macro=macro)
                    return
        # fallback: emite linha por linha
        for fld, ins in run:
            self.emit_line(fld, ins)

    def flush_ctrl_run(self):
        run = self.ctrl_run
        self.ctrl_run = []
        if not run:
            return
        collapsed = self._detect_call_ret_opaque(run)
        if collapsed:
            src_call, real_target = collapsed
            self.emit_line(run[0][0], "",
                           macro=f"CALL_RET_OPAQUE_JUMP {src_call} -> {real_target}")
            return
        for fld, ins in run:
            self.emit_line(fld, ins)

    def _detect_call_ret_opaque(self, run):
        """
        Padrao:
          call STUB        ; run[0]
          ret              ; run[1] (STUB = ret puro, rip == alvo do call)
          jcc curto        ; delta <= 0x20 (0+)
          nop              ; opcional
          jmp REAL         ; alvo distante real (ultimo jmp do run)
        Retorna (src_call, real_target) ou None.
        """
        if len(run) < 3:
            return None
        m = re.match(r"call\s+0x([0-9A-Fa-f]+)", run[0][1])
        if not m:
            return None
        call_target = m.group(1).lower().lstrip("0")
        # run[1] deve ser ret no alvo do call
        if mnem_of(run[1][1]) != "ret":
            return None
        if run[1][0].get("rip", "").lower().lstrip("0") != call_target:
            return None
        # atravessa jcc curto / nop / jmp curto ate o jmp final (alvo distante real)
        real = None
        consumed = 0
        last_dst = None
        for fld, ins in run[2:]:
            mn = mnem_of(ins)
            if mn == "nop":
                consumed += 1
                continue
            jm = re.match(r"j[a-z]+\s+0x([0-9A-Fa-f]+)", ins)
            if jm:
                dst = int(jm.group(1), 16)
                src = pint(fld.get("rip"))
                delta = abs(dst - (src or 0))
                last_dst = dst
                if mn == "jmp":
                    consumed += 1
                    if delta > 0x20:
                        real = jm.group(1).upper()
                        break
                    continue
                if delta <= 0x20:
                    consumed += 1
                    continue
                return None
            return None
        if real is None or consumed == 0:
            return None
        return (run[0][0].get("rip", "").upper(), real)

    def _detect_bwc(self, run):
        for i in range(len(run) - 6):
            seq = run[i:i + 7]
            m = [mnem_of(x[1]) for x in seq]
            if m != ["mov", "not", "and", "not", "and", "not", "add"]:
                continue
            src = None
            dst = None
            mm = re.search(r"mov\s+([a-z0-9]+),\s*([a-z0-9]+)", seq[0][1])
            if not mm:
                continue
            tmp, src = mm.group(1), mm.group(2)
            mm2 = re.search(r"and\s+([a-z0-9]+),\s*([a-z0-9]+)", seq[2][1])
            if not mm2:
                continue
            dst = mm2.group(2)
            src_v = pint(seq[0][0].get(src))
            dst_v = pint(run[-1][0].get(dst)) if i + 7 == len(run) else pint(seq[6][0].get(dst))
            if src_v is not None and dst_v == src_v:
                return (src, dst)
        return None

    def run(self, trace: Path, outdir: Path):
        outdir.mkdir(parents=True, exist_ok=True)
        lines_iter = iter(open(trace, "r", errors="replace", encoding="utf-8"))
        for line in lines_iter:
            if not line.lstrip().startswith("STEP"):
                continue
            fld = parse_fields(line)
            rip = pint(fld.get("rip"))
            if rip is None:
                continue
            ins = fld.get("ins", "")
            m = mnem_of(ins)
            self.orig += 1
            is_ctrl = (m in CTRL_MNEMS or m.startswith("j")) and m not in BIT_MANIP
            if m in BIT_MANIP:
                self.flush_arith_run(fld)
                self.flush_ctrl_run()
                self.rot_run.append((fld, ins))
            elif m in ARITH_EXTRA:
                self.flush_rot_run(fld)
                self.flush_ctrl_run()
                self.arith_run.append((fld, ins))
            elif is_ctrl:
                self.flush_rot_run(fld)
                self.flush_arith_run(fld)
                self.ctrl_run.append((fld, ins))
            else:
                self.flush_rot_run(fld)
                self.flush_arith_run(fld)
                self.flush_ctrl_run()
                self.emit_line(fld, ins)
        self.flush_rot_run(None)
        self.flush_arith_run(None)
        self.flush_ctrl_run()
        (outdir / "steps_deobf.log").write_text("\n".join(self.out) + "\n", encoding="utf-8")
        md = ["# Deobfuscation stats v4", "",
              f"- linhas originais: {self.orig}",
              f"- linhas emitidas: {self.emit}",
              f"- reducao: {self.orig - self.emit} ({100 * (self.orig - self.emit) / max(1, self.orig):.1f}%)",
              "", "## Macros aplicados", "", "| macro | count |", "|---|---|"]
        for k, v in sorted(self.macros.items(), key=lambda x: -x[1]):
            md.append(f"| {k} | {v} |")
        (outdir / "deobf_stats.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="steps_full.log")
    ap.add_argument("--outdir", default="out/deobf")
    args = ap.parse_args()
    d = Deobf()
    d.run(Path(args.trace), Path(args.outdir))
    print(f"orig={d.orig} deobf={d.emit} reducao={100 * (d.orig - d.emit) / max(1, d.orig):.1f}%")
    for k, v in sorted(d.macros.items(), key=lambda x: -x[1])[:15]:
        print(f"  {v:5d} {k}")
    print(f"wrote outputs to {args.outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
