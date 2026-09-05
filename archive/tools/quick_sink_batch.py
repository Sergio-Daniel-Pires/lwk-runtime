#!/usr/bin/env python3
"""
quick_sink_batch.py

Scanner leve para todos os acessos do tipo:

  [rsp+rax*1+0x5C8]

no bloco desejado. Não faz simbolic execution, não carrega o trace inteiro.

Saida: uma linha por match com:
  - trace line
  - RIP
  - instruction
  - RAX (offset)
  - estado alvo (state[<RAX>])

Uso:
  python quick_sink_batch.py steps_full.log --block-start 1432847A0 --block-end 143284FB5
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

MASK64 = (1 << 64) - 1
FIELD_RE = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>"[^"]*"|\S+)')


def parse_int(s: str | None) -> int | None:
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
    ap.add_argument("--block-start", default="1432847A0")
    ap.add_argument("--block-end", default="143284FB5")
    ap.add_argument("--pattern", default=r"\[rsp\+rax\*1\+0x5C8\]")
    args = ap.parse_args()

    start = parse_int(args.block_start)
    end = parse_int(args.block_end)
    if start is None or end is None:
        raise SystemExit("invalid block range")

    pat = re.compile(args.pattern, re.IGNORECASE)
    matches = []

    with Path(args.trace).open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            rip, ins, regs = parse_step(raw)
            if rip is None or rip < start or rip > end:
                continue
            if not pat.search(ins):
                continue
            rax = regs.get("rax")
            if rax is None:
                target = "state[UNKNOWN]"
            else:
                target = f"state[{rax:02X}]"
            matches.append((line_no, rip, ins, rax, regs.get("rsp"), target))

    print(f"matches={len(matches)}")
    for n, (line_no, rip, ins, rax, rsp, target) in enumerate(matches, 1):
        print(f"#{n} line={line_no} rip={rip:016X} rax={fmt(rax)} rsp={fmt(rsp)} target={target}")
        print(f"    {ins}")


if __name__ == "__main__":
    main()
