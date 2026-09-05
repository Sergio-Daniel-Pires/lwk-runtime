#!/usr/bin/env python3
"""
quick_sink_check.py

Checagem rápida do sink:
  143284899 mov rdx, [rsp+rax+0x5C8]

Objetivo:
  - varrer o trace em streaming;
  - capturar as ocorrências do sink;
  - mostrar o valor de `rax` no sink (deve ser C0);
  - confirmar o acesso final `state[C0]`;
  - evitar qualquer carga simbólica pesada.

Uso:
  python quick_sink_check.py steps_full.log

Opcional:
  --sink-rip 143284899
  --occurrences 3
  --window 68
"""

from __future__ import annotations

import argparse
import re
from collections import deque
from pathlib import Path

MASK64 = (1 << 64) - 1

FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')


def parse_int(s: str | None) -> int | None:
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


def fmt(x: int | None) -> str:
    return "UNKNOWN" if x is None else f"{x:016X}"


def parse_step(line: str):
    fields = {}
    for m in FIELD_RE.finditer(line):
        val = m.group("val")
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[m.group("key")] = val
    rip = parse_int(fields.get("rip"))
    ins = fields.get("ins", "")
    regs = {}
    for k in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
        if k in fields:
            v = parse_int(fields[k])
            if v is not None:
                regs[k] = v
    return rip, ins, regs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("trace")
    ap.add_argument("--sink-rip", default="143284899")
    ap.add_argument("--occurrences", type=int, default=3)
    ap.add_argument("--window", type=int, default=68)
    args = ap.parse_args()

    sink_rip = parse_int(args.sink_rip)
    if sink_rip is None:
        raise SystemExit("invalid --sink-rip")

    buf = deque(maxlen=args.window)
    seen = 0
    line_no = 0

    with Path(args.trace).open("r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line_no += 1
            rip, ins, regs = parse_step(raw)
            if rip is None:
                continue
            step = {"line": line_no, "rip": rip, "ins": ins, "regs": regs, "raw": raw.rstrip("\n")}
            if rip == sink_rip:
                seen += 1
                print(f"=== sink #{seen} at trace line {line_no} ===")
                print(f"ins: {ins}")
                print(f"rax: {fmt(regs.get('rax'))}")
                print(f"rdx: {fmt(regs.get('rdx'))}")
                print(f"rsp: {fmt(regs.get('rsp'))}")
                if regs.get("rax") == 0xC0:
                    print("offset: 0xC0 -> [rsp+0x5C8+0xC0] = state[C0]")
                else:
                    print("offset: unexpected (rax != 0xC0)")
                print("last steps:")
                for prev in list(buf)[-6:]:
                    print(f"  {prev['line']}: {prev['ins']} | rax={fmt(prev['regs'].get('rax'))} rdx={fmt(prev['regs'].get('rdx'))}")
                print()
                if seen >= args.occurrences:
                    break
            buf.append(step)

    print(f"done: seen={seen}")


if __name__ == "__main__":
    main()
