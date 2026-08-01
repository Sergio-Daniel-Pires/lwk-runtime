#!/usr/bin/env python3
"""
collapse_jumps_callstack_v2.py

Melhorias sobre a versão anterior:
  - --out-prefix aceita pasta e cria diretórios automaticamente.
      Ex: --out-prefix out/first_verf_stack
      Gera:
        out/first_verf_stack.events.csv
        out/first_verf_stack.calltree.txt
        etc.

  - calltree.txt colapsa repetições consecutivas/hot cycles dentro do mesmo frame.
    Ex:
      142F13B71 -> 142D68E9C
      14306872A -> 142F0E670
      142F13B71 -> 142D68E9C
      14306872A -> 142F0E670
    vira:
      [REPEAT xN] sequence len=2
        142F13B71 jmp rax -> 142D68E9C
        14306872A jmp rax -> 142F0E670

  - summary inclui top repeated sequences por frame.

Formato de log esperado:
  Jump from {p:cip} to {i:cip} rax:{rax} rdx:{rdx} rcx:{rcx} r8:{r8} r9:{r9} r10:{r10} r11:{r11}

Exemplo:
  python collapse_jumps_callstack_v2.py trace.log --out-prefix out/first_verf_stack
"""

from __future__ import annotations

import argparse
import csv
import html
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


ADDR_RE = r"(?:0x)?[0-9A-Fa-f]{8,16}"

LINE_RE = re.compile(
    rf"^\s*Jump\s+from\s+(?P<src>{ADDR_RE})\s+to\s+(?P<ins>.*?)(?:\s+(?P<regs>(?:[a-z][a-z0-9]*:[0-9A-Fa-f`x]+(?:\s+|$))+))?\s*$",
    re.IGNORECASE,
)

REG_RE = re.compile(
    r"\b(?P<reg>r(?:ax|bx|cx|dx|sp|bp|si|di|8|9|10|11|12|13|14|15)|e(?:ax|bx|cx|dx)|[abcd][lh]|[cd]ip):(?P<val>[0-9A-Fa-f`x]+)\b",
    re.IGNORECASE,
)

INS_RE = re.compile(
    rf"(?P<mnem>ret|call|jmp|j[a-z]+)\b(?:\s+(?P<op>[^\s]+))?",
    re.IGNORECASE,
)

COND_MNEMS = {
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
    "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz", "jrcxz",
}

INDIRECT_REGS = {
    "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "eax", "ebx", "ecx", "edx",
}


def norm_addr(s: str | None) -> Optional[int]:
    if not s:
        return None
    s = s.strip().replace("`", "")
    if s.lower().startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def fmt_addr(x: Optional[int]) -> str:
    return "" if x is None else f"{x:016X}"


def dot_id(addr: Optional[int]) -> str:
    if addr is None:
        return "nUNKNOWN"
    return "n" + fmt_addr(addr)


def parse_regs(reg_text: str | None) -> dict[str, int]:
    regs = {}
    if not reg_text:
        return regs
    for m in REG_RE.finditer(reg_text):
        regs[m.group("reg").lower()] = norm_addr(m.group("val")) or 0
    return regs


@dataclass
class Event:
    idx: int
    raw: str
    src: int
    ins: str
    regs: dict[str, int] = field(default_factory=dict)

    mnem: str = ""
    op: str = ""
    target: Optional[int] = None
    target_reg: str = ""
    resolved: Optional[int] = None
    kind: str = "UNKNOWN"

    chain_id: Optional[int] = None
    chain_target: Optional[int] = None

    depth_before: int = 0
    depth_after: int = 0
    frame_id_before: int = 0
    frame_id_after: int = 0
    parent_frame_id: int = 0
    callsite_frame_id: int = 0


@dataclass
class Frame:
    frame_id: int
    parent_frame_id: int
    depth: int
    callsite: int
    target: int
    start_idx: int
    end_idx: Optional[int] = None
    ret_src: Optional[int] = None
    return_to_observed: Optional[int] = None
    closed_by: str = ""


@dataclass
class FoldedItem:
    repeat: int
    seq: list[Event]


def parse_event(idx: int, line: str) -> Optional[Event]:
    m = LINE_RE.match(line)
    if not m:
        return None

    src = norm_addr(m.group("src"))
    if src is None:
        return None

    ins = (m.group("ins") or "").strip()
    regs = parse_regs(m.group("regs"))

    ev = Event(idx=idx, raw=line.rstrip("\n"), src=src, ins=ins, regs=regs)

    im = INS_RE.search(ins)
    if not im:
        return ev

    ev.mnem = im.group("mnem").lower()
    ev.op = (im.group("op") or "").strip().rstrip(",")

    op_l = ev.op.lower()
    if op_l in INDIRECT_REGS:
        ev.target_reg = op_l
        ev.resolved = regs.get(op_l)
        ev.target = ev.resolved
    else:
        ev.target = norm_addr(op_l)
        ev.resolved = ev.target

    return ev


def initial_kind(ev: Event) -> str:
    m = ev.mnem
    if m == "ret":
        return "RET"
    if m == "call":
        return "CALL"
    if m == "jmp":
        if ev.target_reg:
            return "INDIRECT_JMP_RESOLVED" if ev.resolved is not None else "INDIRECT_JMP_UNRESOLVED"
        return "DIRECT_JMP" if ev.resolved is not None else "JMP_UNKNOWN"
    if m.startswith("j"):
        return "COND_JMP" if ev.resolved is not None else "COND_JMP_UNKNOWN"
    return "UNKNOWN"


def mark_pad_calls(events: list[Event]) -> None:
    for ev in events:
        ev.kind = initial_kind(ev)

    for i, ev in enumerate(events[:-1]):
        if ev.kind != "CALL" or ev.resolved is None:
            continue
        nxt = events[i + 1]
        if nxt.src == ev.resolved and nxt.mnem == "ret":
            ev.kind = "PAD_CALL_RET"
            nxt.kind = "PAD_RET_FOR_CALL_RET"

    for ev in events:
        if ev.kind in {"DIRECT_JMP", "COND_JMP"} and ev.resolved is not None:
            delta = abs(ev.resolved - ev.src)
            if delta <= 0x20:
                ev.kind = "PAD_NEAR_JMP" if ev.mnem == "jmp" else "PAD_NEAR_JCC"


def mark_call_ret_opaque_chains(events: list[Event]) -> None:
    """
    Detecta cadeias CALL_RET_TRAMPOLINE + OPAQUE_JCC_PAD + SHORT_JUMP_CHAIN:

        call STUB      ; PAD_CALL_RET
        ret            ; PAD_RET_FOR_CALL_RET  (STUB = ret puro)
        jcc SHORT      ; jcc curto (0x20) -> cai no mesmo jmp
        nop            ; opcional
        jmp REAL       ; alvo distante real

    Colapsa a cadeia em uma edge direta e registra em ev.chain_target:
        src_call -> REAL  kind = CALL_RET_OPAQUE_JUMP
    """
    n = len(events)
    i = 0
    while i < n:
        ev = events[i]
        if ev.kind != "PAD_CALL_RET" or ev.resolved is None:
            i += 1
            continue

        # procura o alvo real: sequencia de jumps apos o ret; alvo = resolved do ultimo
        j = i + 1
        real = None
        real_idx = None
        consumed_any = False
        while j < n:
            e = events[j]
            if e.kind == "PAD_RET_FOR_CALL_RET":
                j += 1
                consumed_any = True
                continue
            if e.kind in {"PAD_NEAR_JCC", "PAD_NEAR_JMP", "COND_JMP", "DIRECT_JMP"} and e.resolved is not None:
                real = e.resolved
                real_idx = j
                consumed_any = True
                j += 1
                continue
            break

        if real is None or not consumed_any or real_idx == i + 1:
            i += 1
            continue

        # marca a cadeia inteira
        ev.kind = "CALL_RET_TRAMPOLINE"
        ev.chain_id = i
        ev.chain_target = real
        events[real_idx].kind = "OPAQUE_JUMP_CHAIN_TARGET"
        events[real_idx].chain_id = i
        events[real_idx].chain_target = real
        for k in range(i + 1, real_idx):
            e = events[k]
            if e.kind in {"PAD_RET_FOR_CALL_RET", "PAD_NEAR_JCC", "PAD_NEAR_JMP"}:
                if e.kind == "PAD_RET_FOR_CALL_RET":
                    e.kind = "OPAQUE_RET_STUB"
                else:
                    e.kind = "OPAQUE_JUMP_CHAIN"
                e.chain_id = i
        i = real_idx + 1


def reconstruct_stack(events: list[Event]) -> list[Frame]:
    frames: list[Frame] = []
    stack: list[Frame] = []

    root = Frame(
        frame_id=0,
        parent_frame_id=-1,
        depth=0,
        callsite=0,
        target=0,
        start_idx=0,
        closed_by="root",
    )
    frames.append(root)
    next_frame_id = 1

    for i, ev in enumerate(events):
        current = stack[-1] if stack else root

        ev.depth_before = len(stack)
        ev.frame_id_before = current.frame_id
        ev.parent_frame_id = current.parent_frame_id

        if ev.kind == "CALL" and ev.resolved is not None:
            fr = Frame(
                frame_id=next_frame_id,
                parent_frame_id=current.frame_id,
                depth=len(stack) + 1,
                callsite=ev.src,
                target=ev.resolved,
                start_idx=ev.idx,
            )
            frames.append(fr)
            stack.append(fr)
            ev.callsite_frame_id = fr.frame_id
            next_frame_id += 1

        elif ev.kind == "RET":
            if stack:
                fr = stack.pop()
                fr.end_idx = ev.idx
                fr.ret_src = ev.src
                fr.return_to_observed = events[i + 1].src if i + 1 < len(events) else None
                fr.closed_by = "ret"

        ev.depth_after = len(stack)
        ev.frame_id_after = stack[-1].frame_id if stack else root.frame_id

    for fr in stack:
        fr.end_idx = events[-1].idx if events else None
        fr.closed_by = "open_at_trace_end_or_tailjmp"

    return frames


def event_sig(ev: Event) -> tuple:
    """
    Assinatura usada para detectar repetição.
    Inclui src, mnem, op, resolved, kind.
    Não inclui idx nem frame.
    """
    return (ev.src, ev.mnem, ev.op.lower(), ev.resolved, ev.kind)


def fold_repeated_sequences(
    events: list[Event],
    min_repeats: int = 3,
    max_seq_len: int = 12,
) -> list[FoldedItem]:
    """
    Greedy fold de sequências consecutivas repetidas.

    Exemplo:
      A B A B A B C
    vira:
      [repeat=3, seq=[A,B]], [repeat=1, seq=[C]]

    Escolhe a maior sequência que se repete no ponto atual.
    """
    out: list[FoldedItem] = []
    sigs = [event_sig(ev) for ev in events]
    n = len(events)
    i = 0

    while i < n:
        best_len = 0
        best_rep = 0

        max_l = min(max_seq_len, (n - i) // min_repeats if min_repeats > 0 else max_seq_len)
        for L in range(1, max_l + 1):
            seq = sigs[i:i + L]
            rep = 1
            while i + (rep + 1) * L <= n and sigs[i + rep * L:i + (rep + 1) * L] == seq:
                rep += 1
            if rep >= min_repeats:
                # preferir maior cobertura, depois maior L
                if rep * L > best_rep * best_len or (rep * L == best_rep * best_len and L > best_len):
                    best_len = L
                    best_rep = rep

        if best_len:
            out.append(FoldedItem(repeat=best_rep, seq=events[i:i + best_len]))
            i += best_len * best_rep
        else:
            out.append(FoldedItem(repeat=1, seq=[events[i]]))
            i += 1

    return out


def edge_key(ev: Event):
    return (ev.src, ev.resolved, ev.mnem, ev.op.lower(), ev.kind)


def write_events_csv(path: Path, events: list[Event]) -> None:
    cols = [
        "idx", "src", "mnem", "op", "kind", "target", "target_reg",
        "resolved", "depth_before", "depth_after",
        "frame_id_before", "frame_id_after", "callsite_frame_id",
        "raw", "rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsp",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for ev in events:
            row = {
                "idx": ev.idx,
                "src": fmt_addr(ev.src),
                "mnem": ev.mnem,
                "op": ev.op,
                "kind": ev.kind,
                "target": fmt_addr(ev.target),
                "target_reg": ev.target_reg,
                "resolved": fmt_addr(ev.resolved),
                "depth_before": ev.depth_before,
                "depth_after": ev.depth_after,
                "frame_id_before": ev.frame_id_before,
                "frame_id_after": ev.frame_id_after,
                "callsite_frame_id": ev.callsite_frame_id,
                "raw": ev.raw,
            }
            for r in ["rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsp"]:
                row[r] = fmt_addr(ev.regs.get(r))
            w.writerow(row)


def write_frames_csv(path: Path, frames: list[Frame]) -> None:
    cols = [
        "frame_id", "parent_frame_id", "depth", "callsite", "target",
        "start_idx", "end_idx", "ret_src", "return_to_observed", "closed_by",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for fr in frames:
            w.writerow({
                "frame_id": fr.frame_id,
                "parent_frame_id": fr.parent_frame_id,
                "depth": fr.depth,
                "callsite": fmt_addr(fr.callsite),
                "target": fmt_addr(fr.target),
                "start_idx": fr.start_idx,
                "end_idx": "" if fr.end_idx is None else fr.end_idx,
                "ret_src": fmt_addr(fr.ret_src),
                "return_to_observed": fmt_addr(fr.return_to_observed),
                "closed_by": fr.closed_by,
            })


def write_unique_edges_csv(path: Path, events: list[Event]) -> Counter:
    ctr = Counter()
    first_idx = {}
    last_idx = {}
    for ev in events:
        if ev.resolved is None or ev.chain_id is not None:
            continue
        k = edge_key(ev)
        ctr[k] += 1
        first_idx.setdefault(k, ev.idx)
        last_idx[k] = ev.idx

    # edges colapsadas: CALL_RET_TRAMPOLINE -> alvo real
    chain_ctr = Counter()
    chain_first = {}
    chain_last = {}
    for ev in events:
        if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
            k = ("CALL_RET_OPAQUE_JUMP", ev.src, ev.chain_target)
            chain_ctr[k] += 1
            chain_first.setdefault(k, ev.idx)
            chain_last[k] = ev.idx

    cols = ["count", "first_idx", "last_idx", "src", "dst", "mnem", "op", "kind"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for k, count in chain_ctr.most_common():
            kind, src, dst = k
            w.writerow({
                "count": count,
                "first_idx": chain_first[k],
                "last_idx": chain_last[k],
                "src": fmt_addr(src),
                "dst": fmt_addr(dst),
                "mnem": "chain",
                "op": "call-ret->jcc->jmp",
                "kind": kind,
            })
        for k, count in ctr.most_common():
            src, dst, mnem, op, kind = k
            w.writerow({
                "count": count,
                "first_idx": first_idx[k],
                "last_idx": last_idx[k],
                "src": fmt_addr(src),
                "dst": fmt_addr(dst),
                "mnem": mnem,
                "op": op,
                "kind": kind,
            })
    return ctr


def collect_sequence_counts(events: list[Event], max_seq_len: int = 8) -> Counter:
    """
    Conta sequências repetidas por assinatura, útil para summary.
    """
    sigs = [event_sig(ev) for ev in events]
    ctr = Counter()
    n = len(sigs)
    for L in range(1, max_seq_len + 1):
        for i in range(0, n - L + 1):
            ctr[tuple(sigs[i:i + L])] += 1
    return ctr


def format_event(ev: Event) -> str:
    reg = f" ({ev.target_reg})" if ev.target_reg else ""
    return (
        f"#{ev.idx:<5} {fmt_addr(ev.src)} "
        f"{ev.mnem:<5} {ev.op:<18} {ev.kind:<24} -> {fmt_addr(ev.resolved)}{reg}"
    )


def write_calltree(
    path: Path,
    events: list[Event],
    frames: list[Frame],
    max_events_per_frame: int = 120,
    fold_repeats: bool = True,
    min_repeat: int = 3,
    max_seq_len: int = 12,
) -> None:
    children = defaultdict(list)
    for fr in frames:
        children[fr.parent_frame_id].append(fr)

    frame_events = defaultdict(list)
    for ev in events:
        if ev.kind in {"CALL", "RET", "INDIRECT_JMP_RESOLVED", "INDIRECT_JMP_UNRESOLVED", "COND_JMP"}:
            frame_events[ev.frame_id_before].append(ev)

    with path.open("w", encoding="utf-8") as f:
        def rec(fr: Frame, indent: int = 0):
            pad = "  " * indent
            if fr.frame_id == 0:
                f.write("ROOT frame\n")
            else:
                f.write(
                    f"{pad}frame {fr.frame_id} depth={fr.depth} "
                    f"call {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)} "
                    f"idx={fr.start_idx}..{fr.end_idx} closed_by={fr.closed_by}"
                )
                if fr.ret_src:
                    f.write(f" ret={fmt_addr(fr.ret_src)} next_obs={fmt_addr(fr.return_to_observed)}")
                f.write("\n")

            evs = frame_events.get(fr.frame_id, [])
            printed = 0

            if fold_repeats:
                folded = fold_repeated_sequences(evs, min_repeats=min_repeat, max_seq_len=max_seq_len)
                for item in folded:
                    if printed >= max_events_per_frame:
                        remaining = sum(len(x.seq) * x.repeat for x in folded[folded.index(item):])
                        f.write(f"{pad}  ... {remaining} more relevant events in this frame\n")
                        break

                    if item.repeat > 1:
                        f.write(
                            f"{pad}  [REPEAT x{item.repeat}] sequence len={len(item.seq)} "
                            f"idx={item.seq[0].idx}..{item.seq[-1].idx}\n"
                        )
                        for ev in item.seq:
                            f.write(f"{pad}    {format_event(ev)}\n")
                        printed += len(item.seq)
                    else:
                        f.write(f"{pad}  {format_event(item.seq[0])}\n")
                        printed += 1
            else:
                for ev in evs[:max_events_per_frame]:
                    f.write(f"{pad}  {format_event(ev)}\n")
                if len(evs) > max_events_per_frame:
                    f.write(f"{pad}  ... {len(evs) - max_events_per_frame} more relevant events in this frame\n")

            for child in children.get(fr.frame_id, []):
                rec(child, indent + 1)

        rec(frames[0])


def edge_color(kind: str) -> str:
    if kind == "CALL":
        return "blue"
    if kind.startswith("INDIRECT"):
        return "red"
    if kind == "COND_JMP":
        return "orange"
    if kind.startswith("PAD"):
        return "gray"
    if kind == "DIRECT_JMP":
        return "purple"
    if kind == "RET":
        return "green"
    return "black"


def write_flat_dot(path: Path, edge_counts: Counter, hot_threshold: int = 5, important_only: bool = False) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write("digraph cf {\n")
        f.write("  rankdir=LR;\n")
        f.write("  graph [overlap=false, splines=true];\n")
        f.write("  node [shape=box,fontname=Consolas,fontsize=10];\n")
        f.write("  edge [fontname=Consolas,fontsize=9];\n")

        for (src, dst, mnem, op, kind), count in edge_counts.most_common():
            if dst is None:
                continue
            if important_only:
                important = (
                    kind == "CALL"
                    or kind.startswith("INDIRECT")
                    or kind == "COND_JMP"
                    or (count >= hot_threshold and not kind.startswith("PAD"))
                )
                if not important:
                    continue

            penwidth = min(6, 1 + count // hot_threshold) if hot_threshold > 0 else 1
            label = f"{mnem} {op}\\n{kind} x{count}"
            color = edge_color(kind)

            f.write(f'  {dot_id(src)} [label="{fmt_addr(src)}"];\n')
            f.write(f'  {dot_id(dst)} [label="{fmt_addr(dst)}"];\n')
            f.write(
                f'  {dot_id(src)} -> {dot_id(dst)} '
                f'[label="{html.escape(label)}", color="{color}", penwidth={penwidth}];\n'
            )

        f.write("}\n")


def write_context_dot(
    path: Path,
    events: list[Event],
    frames: list[Frame],
    max_events: int = 500,
    important_only: bool = True,
) -> None:
    selected = []
    for ev in events:
        if not important_only:
            selected.append(ev)
        else:
            if ev.kind in {"CALL", "RET", "INDIRECT_JMP_RESOLVED", "INDIRECT_JMP_UNRESOLVED", "COND_JMP", "DIRECT_JMP"}:
                if not ev.kind.startswith("PAD"):
                    selected.append(ev)

    if max_events and len(selected) > max_events:
        selected = selected[:max_events]

    selected_ids = {ev.idx for ev in selected}
    by_frame = defaultdict(list)
    for ev in selected:
        by_frame[ev.frame_id_before].append(ev)

    with path.open("w", encoding="utf-8") as f:
        f.write("digraph dynamic_cf {\n")
        f.write("  rankdir=LR;\n")
        f.write("  graph [compound=true, overlap=false, splines=true];\n")
        f.write("  node [shape=box,fontname=Consolas,fontsize=9];\n")
        f.write("  edge [fontname=Consolas,fontsize=8];\n")

        for frame_id, evs in sorted(by_frame.items()):
            label = f"frame {frame_id}"
            if frame_id == 0:
                label = "frame 0 ROOT"
            else:
                fr = next((x for x in frames if x.frame_id == frame_id), None)
                if fr:
                    label = f"frame {frame_id} depth={fr.depth}\\ncall {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)}\\n{fr.closed_by}"

            f.write(f'  subgraph cluster_frame_{frame_id} {{\n')
            f.write(f'    label="{html.escape(label)}";\n')
            f.write('    color="lightgray";\n')
            for ev in evs:
                node = f"e{ev.idx}"
                label_ev = (
                    f"#{ev.idx} d{ev.depth_before} f{ev.frame_id_before}\\n"
                    f"{fmt_addr(ev.src)}\\n"
                    f"{ev.mnem} {ev.op}\\n"
                    f"{ev.kind}"
                )
                f.write(f'    {node} [label="{html.escape(label_ev)}"];\n')
            f.write("  }\n")

        for ev in selected:
            if ev.resolved is None:
                continue
            target_node = dot_id(ev.resolved)
            f.write(f'  {target_node} [label="{fmt_addr(ev.resolved)}", shape=ellipse];\n')
            color = edge_color(ev.kind)
            label = f"{ev.mnem} {ev.op}"
            f.write(f'  e{ev.idx} -> {target_node} [label="{html.escape(label)}", color="{color}"];\n')

        for a, b in zip(selected, selected[1:]):
            f.write(f'  e{a.idx} -> e{b.idx} [style=dotted, color="gray", label="next"];\n')

        call_events_by_frame = {ev.callsite_frame_id: ev for ev in events if ev.callsite_frame_id}
        for frame_id, evs in by_frame.items():
            if frame_id == 0 or not evs:
                continue
            call_ev = call_events_by_frame.get(frame_id)
            if call_ev and call_ev.idx in selected_ids:
                f.write(
                    f'  e{call_ev.idx} -> e{evs[0].idx} '
                    f'[style=dashed, color="blue", label="enter frame"];\n'
                )

        f.write("}\n")


def summarize_repeated_sequences(events: list[Event], frames: list[Frame], max_seq_len: int = 8, top_n: int = 20):
    frame_events = defaultdict(list)
    for ev in events:
        if ev.kind in {"CALL", "RET", "INDIRECT_JMP_RESOLVED", "INDIRECT_JMP_UNRESOLVED", "COND_JMP"}:
            frame_events[ev.frame_id_before].append(ev)

    summaries = []
    for fr in frames:
        evs = frame_events.get(fr.frame_id, [])
        folded = fold_repeated_sequences(evs, min_repeats=3, max_seq_len=max_seq_len)
        for item in folded:
            if item.repeat > 1:
                summaries.append((item.repeat * len(item.seq), item.repeat, len(item.seq), fr.frame_id, item.seq))
    summaries.sort(reverse=True, key=lambda x: (x[0], x[1], x[2]))
    return summaries[:top_n]


def write_summary(path: Path, events: list[Event], frames: list[Frame], edge_counts: Counter) -> None:
    kind_counts = Counter(ev.kind for ev in events)
    unresolved = [ev for ev in events if ev.kind == "INDIRECT_JMP_UNRESOLVED"]
    real_calls = [ev for ev in events if ev.kind == "CALL"]
    indirects = [ev for ev in events if ev.kind.startswith("INDIRECT_JMP")]

    with path.open("w", encoding="utf-8") as f:
        f.write(f"events={len(events)}\n")
        f.write(f"frames={len(frames)}\n\n")

        f.write("kind_counts:\n")
        for k, v in kind_counts.most_common():
            f.write(f"  {k}: {v}\n")

        f.write("\nreal_calls:\n")
        for ev in real_calls:
            f.write(f"  #{ev.idx} d{ev.depth_before} f{ev.frame_id_before} {fmt_addr(ev.src)} call -> {fmt_addr(ev.resolved)} frame={ev.callsite_frame_id}\n")

        f.write("\nframes:\n")
        for fr in frames:
            if fr.frame_id == 0:
                continue
            f.write(
                f"  frame {fr.frame_id} parent={fr.parent_frame_id} depth={fr.depth} "
                f"{fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)} "
                f"idx={fr.start_idx}..{fr.end_idx} closed_by={fr.closed_by}"
            )
            if fr.ret_src:
                f.write(f" ret={fmt_addr(fr.ret_src)} next_obs={fmt_addr(fr.return_to_observed)}")
            f.write("\n")

        f.write("\nunresolved_indirects:\n")
        for ev in unresolved:
            f.write(f"  #{ev.idx} {fmt_addr(ev.src)} {ev.ins} regs={ev.regs}\n")

        f.write("\nunique_indirect_edges:\n")
        seen = set()
        for ev in indirects:
            if ev.resolved is None:
                continue
            k = (ev.src, ev.resolved, ev.target_reg)
            if k in seen:
                continue
            seen.add(k)
            count = sum(1 for x in indirects if x.src == ev.src and x.resolved == ev.resolved and x.target_reg == ev.target_reg)
            f.write(f"  {fmt_addr(ev.src)} jmp {ev.target_reg} -> {fmt_addr(ev.resolved)} x{count}\n")

        f.write("\nopaque_call_ret_chains:\n")
        chain_edges = Counter()
        for ev in events:
            if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
                chain_edges[(ev.src, ev.chain_target)] += 1
        for (src, dst), count in chain_edges.most_common():
            f.write(f"  x{count:<4} {fmt_addr(src)} -> {fmt_addr(dst)} CALL_RET_OPAQUE_JUMP\n")
        if not chain_edges:
            f.write("  (nenhuma)\n")

        f.write("\ntop_repeated_edges:\n")
        for (src, dst, mnem, op, kind), count in edge_counts.most_common(50):
            f.write(f"  x{count:<4} {fmt_addr(src)} -> {fmt_addr(dst)} {mnem} {op} {kind}\n")
        f.write("\ntop_repeated_sequences_by_frame:\n")
        for coverage, repeat, seq_len, frame_id, seq in summarize_repeated_sequences(events, frames):
            f.write(f"  frame={frame_id} repeat=x{repeat} seq_len={seq_len} coverage={coverage} idx={seq[0].idx}..{seq[-1].idx}\n")
            for ev in seq:
                f.write(f"    {fmt_addr(ev.src)} {ev.mnem} {ev.op} -> {fmt_addr(ev.resolved)} {ev.kind}\n")


def ensure_prefix(prefix_arg: str) -> Path:
    prefix = Path(prefix_arg)
    if prefix.parent and str(prefix.parent) not in ("", "."):
        prefix.parent.mkdir(parents=True, exist_ok=True)
    return prefix


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", help="trace log")
    ap.add_argument("--out-prefix", default="cf", help="prefix, can include directory: out/name")
    ap.add_argument("--hot-threshold", type=int, default=5)
    ap.add_argument("--context-max-events", type=int, default=500)
    ap.add_argument("--context-all", action="store_true", help="include pads/noise in context graph")
    ap.add_argument("--calltree-max-events-per-frame", type=int, default=140)
    ap.add_argument("--no-fold", action="store_true", help="disable repeated-sequence folding in calltree")
    ap.add_argument("--min-repeat", type=int, default=3)
    ap.add_argument("--max-seq-len", type=int, default=12)
    args = ap.parse_args()

    lines = Path(args.log).read_text(errors="replace").splitlines()
    events = []
    for i, line in enumerate(lines):
        ev = parse_event(i, line)
        if ev is not None:
            events.append(ev)

    mark_pad_calls(events)
    mark_call_ret_opaque_chains(events)
    frames = reconstruct_stack(events)

    prefix = ensure_prefix(args.out_prefix)

    write_events_csv(prefix.with_suffix(".events.csv"), events)
    write_frames_csv(prefix.with_suffix(".frames.csv"), frames)
    edge_counts = write_unique_edges_csv(prefix.with_suffix(".unique_edges.csv"), events)
    write_calltree(
        prefix.with_suffix(".calltree.txt"),
        events,
        frames,
        max_events_per_frame=args.calltree_max_events_per_frame,
        fold_repeats=not args.no_fold,
        min_repeat=args.min_repeat,
        max_seq_len=args.max_seq_len,
    )
    write_summary(prefix.with_suffix(".summary.txt"), events, frames, edge_counts)
    write_flat_dot(prefix.with_suffix(".flat.dot"), edge_counts, args.hot_threshold, important_only=False)
    write_flat_dot(prefix.with_suffix(".important.dot"), edge_counts, args.hot_threshold, important_only=True)
    write_context_dot(
        prefix.with_suffix(".context.dot"),
        events,
        frames,
        max_events=args.context_max_events,
        important_only=not args.context_all,
    )

    print(f"wrote {prefix.with_suffix('.events.csv')}")
    print(f"wrote {prefix.with_suffix('.frames.csv')}")
    print(f"wrote {prefix.with_suffix('.unique_edges.csv')}")
    print(f"wrote {prefix.with_suffix('.calltree.txt')}")
    print(f"wrote {prefix.with_suffix('.summary.txt')}")
    print(f"wrote {prefix.with_suffix('.flat.dot')}")
    print(f"wrote {prefix.with_suffix('.important.dot')}")
    print(f"wrote {prefix.with_suffix('.context.dot')}")


if __name__ == "__main__":
    main()
