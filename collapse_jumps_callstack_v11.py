#!/usr/bin/env python3
"""
collapse_jumps_callstack_v11.py

Melhorias V11 sobre a versão anterior:
  - refactor de performance/memória para traces every-step grandes;
  - Trace64Record usa snapshot tuple compacto, sem dict de registradores por step;
  - cache único de disassembly+tamanho;
  - Event/Frame/Block usam slots; raw sintético não é retido em modo binário;
  - JCC profile usa contadores em vez de listas por site;
  - graph indexes/flow são pré-computados uma vez e reutilizados;
  - summary de indirect edges deixa de ser O(N²);
  - --tid permite isolar uma thread e evita misturar call stacks multi-thread;
  - --light pula exports visuais pesados; --progress-every mostra progresso/RSS.

Melhorias V10 sobre a versão anterior:
  - classifica JCCs algebraicamente constantes quando o flag-writer imediato prova resultado zero
    (TEST x,0 / AND x,0 / XOR x,x / SUB x,x / CMP x,x).
  - separa ALGEBRAIC_CONST de OBSERVED_ALWAYS_*; perfil observado nunca vira prova.
  - mostra essas classes em calltree/flow/GraphML e events.csv.
  - aceita --address-hints JSON apenas para nomes de navegação (USER_HINT_UNVERIFIED).

Melhorias herdadas:
  - .cytoscape.graphml agora é FLOW ONLY: apenas BLOCKs e fluxo executado, sem FRAME/CONTAINS.
  - .cytoscape_full.graphml preserva a visão flat antiga com FRAME/CALL_FRAME/CONTAINS.
  - calltree principal agora é cronológico: BLOCK -> child FRAME -> resume parent.
  - gera .yed.graphml com FRAMEs como grupos colapsáveis e propriedades editáveis.
  - gera .cytoscape.graphml flat com os mesmos IDs/atributos para filtros e métricas.
  - preserva manual_name/manual_note/status/patch_candidate de um .yed.graphml anterior com o mesmo prefixo.
  - promove comentários de registrador como `rax:obf_block_1_entry_real`
    para o nome do destino/bloco reconstruído.
  - aceita o formato legado (`to ... rax:...`) e o novo formato x64dbg (`ins=[...] rax=...`).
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
  python collapse_jumps_callstack_v8.py trace.log --out-prefix out/first_verf_stack
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import struct
import time
import resource
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

ADDR_RE = r"(?:0x)?[0-9A-Fa-f]{8,16}"

LEGACY_LINE_RE = re.compile(
    rf"^\s*Jump\s+from\s+(?P<src>{ADDR_RE})\s+to\s+(?P<ins>.*?)(?:\s+(?P<regs>(?:[a-z][a-z0-9]*:[0-9A-Fa-f`x]+(?:\s+|$))+))?\s*$",
    re.IGNORECASE,
)

NEW_LINE_RE = re.compile(
    rf"^\s*Jump\s+from\s+(?P<src>{ADDR_RE}).*?\sins=\[(?P<ins>[^]]*)\](?P<tail>.*)$",
    re.IGNORECASE,
)

REG_RE = re.compile(
    r"\b(?P<reg>r(?:ax|bx|cx|dx|sp|bp|si|di|8|9|10|11|12|13|14|15)|e(?:ax|bx|cx|dx)|[abcd][lh]|[cd]ip)\s*[:=]\s*(?P<val>[0-9A-Fa-f`x]+)\b",
    re.IGNORECASE,
)

HEX_FIELD_RE_TEMPLATE = r"\b{field}=([0-9A-Fa-f`x]+)\b"

def parse_hex_field(text: str, field: str) -> int | None:
    m = re.search(HEX_FIELD_RE_TEMPLATE.format(field=re.escape(field)), text, re.IGNORECASE)
    return norm_addr(m.group(1)) if m else None

def parse_int_field(text: str, field: str) -> int | None:
    m = re.search(rf"\b{re.escape(field)}=(-?\d+)\b", text, re.IGNORECASE)
    if not m:
        return None
    try:
        return int(m.group(1), 10)
    except ValueError:
        return None

def parse_bracket_field(text: str, start: str, end: str) -> str:
    a = text.find(start)
    if a < 0:
        return ""
    a += len(start)
    b = text.find(end, a)
    if b < 0:
        return ""
    value = text[a:b]
    return "" if value == "[Formatting Error]" else value

INS_RE = re.compile(
    rf"(?P<mnem>ret|call|jmp|j[a-z]+)\b(?:\s+(?P<op>[^\s]+))?",
    re.IGNORECASE,
)

COND_MNEMS = {
    # canonical names + Intel aliases
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
    "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge",
    "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe",
    "jpo", "js", "jz", "jcxz", "jecxz", "jrcxz",
}

INDIRECT_REGS = {
    "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "eax", "ebx", "ecx", "edx",
}


def _split_asm_operands(ins: str) -> tuple[str, list[str]]:
    ins = re.sub(r"\s+", " ", (ins or "").strip())
    if not ins:
        return "", []
    parts = ins.split(" ", 1)
    mnem = parts[0].lower()
    tail = parts[1] if len(parts) > 1 else ""
    out, cur, depth = [], [], 0
    for ch in tail:
        if ch in "[({": depth += 1
        elif ch in "])}": depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if cur or tail:
        out.append("".join(cur).strip())
    return mnem, [x for x in out if x]


def _parse_zero_immediate(token: str) -> bool:
    t = token.strip().lower().replace("`", "")
    # Strip common size decorators while remaining conservative about memory.
    t = re.sub(r"^(?:byte|word|dword|qword)\s+ptr\s+", "", t)
    if any(c in t for c in "[]"):
        return False
    try:
        return int(t, 0) == 0
    except Exception:
        try:
            return int(t, 16) == 0
        except Exception:
            return False


def _jcc_from_zero_result_flags(mnem: str) -> bool | None:
    """Flags after TEST/AND/XOR zero result or CMP/SUB equal operands.

    For the JCCs below: CF=0, OF=0, ZF=1, SF=0, PF=1.
    AF is undefined but none of these conditions depends on AF.
    """
    m = mnem.lower()
    table = {
        "je": True, "jz": True,
        "jne": False, "jnz": False,
        "jc": False, "jb": False, "jnae": False,
        "jnc": True, "jae": True, "jnb": True,
        "ja": False, "jnbe": False,
        "jbe": True, "jna": True,
        "js": False, "jns": True,
        "jo": False, "jno": True,
        "jp": True, "jpe": True,
        "jnp": False, "jpo": False,
        "jg": False, "jnle": False,
        "jge": True, "jnl": True,
        "jl": False, "jnge": False,
        "jle": True, "jng": True,
    }
    return table.get(m)


def classify_jcc_from_immediate_flag_writer(ev: "Event", prior_ins: str) -> None:
    """Local proof only; never uses observed branch direction as proof."""
    if ev.mnem not in COND_MNEMS or not prior_ins:
        return
    mnem, ops = _split_asm_operands(prior_ins)
    reason = None
    if mnem == "test" and len(ops) >= 2 and (_parse_zero_immediate(ops[0]) or _parse_zero_immediate(ops[1])):
        reason = "TEST operand is immediate zero"
    elif mnem == "and" and len(ops) >= 2 and _parse_zero_immediate(ops[1]):
        reason = "AND source is immediate zero"
    elif mnem in {"xor", "sub", "cmp"} and len(ops) >= 2 and ops[0].lower() == ops[1].lower():
        reason = f"{mnem.upper()} identical operands"
    if reason is None:
        return
    value = _jcc_from_zero_result_flags(ev.mnem)
    if value is None:
        return
    ev.flag_source_ins = prior_ins
    ev.predicate_constant = bool(value)
    ev.predicate_proof = "ALGEBRAIC_PROVEN"
    ev.predicate_reason = reason


def annotate_jcc_profiles(events: list["Event"]) -> None:
    """Observed invariance is a visualization/profile fact, never a proof.

    V11 keeps only counters per static JCC site instead of retaining one extra
    list containing every Event reference.  A second linear pass annotates the
    events in place.
    """
    counts: dict[tuple[int, str], list[int]] = {}
    for ev in events:
        if ev.mnem not in COND_MNEMS or ev.explicit_taken is None:
            continue
        key = (ev.src, ev.mnem)
        row = counts.get(key)
        if row is None:
            row = counts[key] = [0, 0]
        row[0] += 1
        row[1] += int(bool(ev.explicit_taken))
    for ev in events:
        row = counts.get((ev.src, ev.mnem))
        if row is None:
            continue
        visits, taken = row
        not_taken = visits - taken
        if taken and not not_taken:
            profile = "OBSERVED_ALWAYS_TAKEN"
        elif not_taken and not taken:
            profile = "OBSERVED_ALWAYS_NOT_TAKEN"
        else:
            profile = "OBSERVED_VARIES"
        ev.observed_profile = profile
        ev.profile_visits = visits
        ev.profile_taken = taken
        ev.profile_not_taken = not_taken


def load_address_hints(path: Path | None) -> dict[int, str]:
    if path is None or not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    raw = raw.get("addresses", raw) if isinstance(raw, dict) else {}
    out = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            try:
                addr = int(str(key), 0)
            except Exception:
                try: addr = int(str(key), 16)
                except Exception: continue
            name = value if isinstance(value, str) else (value.get("name") if isinstance(value, dict) else None)
            if name:
                out[addr] = f"HINT/{name}"
    return out


def norm_addr(s: str | None) -> int | None:
    if not s:
        return None
    s = s.strip().replace("`", "")
    if s.lower().startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def fmt_addr(x: int | None) -> str:
    return "" if x is None else f"{x:016X}"


def dot_id(addr: int | None) -> str:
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


@dataclass(slots=True)
class Event:
    idx: int
    raw: str
    src: int
    ins: str
    regs: dict[str, int] = field(default_factory=dict)
    opcode: bytes = b""

    mnem: str = ""
    op: str = ""
    target: int | None = None
    target_reg: str = ""
    resolved: int | None = None
    target_name: str = ""
    kind: str = "UNKNOWN"

    chain_id: int | None = None
    chain_target: int | None = None

    depth_before: int = 0
    depth_after: int = 0
    frame_id_before: int = 0
    frame_id_after: int = 0
    parent_frame_id: int = 0
    callsite_frame_id: int = 0

    # Metadados opcionais do formato novo do x64dbg.
    label: str = ""
    comment: str = ""
    dst_label: str = ""
    dst_comment: str = ""
    branchdest: int | None = None
    explicit_taken: bool | None = None
    brtrue: int | None = None
    brfalse: int | None = None
    ret_to: int | None = None
    tid: int | None = None
    rflags: int | None = None
    actual_next_rip: int | None = None

    # V10: classificação visual/semântica conservadora de JCC.
    flag_source_ins: str = ""
    predicate_constant: bool | None = None
    predicate_proof: str = ""
    predicate_reason: str = ""
    observed_profile: str = ""
    profile_visits: int = 0
    profile_taken: int = 0
    profile_not_taken: int = 0

    # Próxima transferência observada no trace bruto.
    # Isso NÃO é necessariamente o destino do salto atual: entre o destino
    # e next_src podem existir várias instruções não registradas.
    next_idx: int | None = None
    next_src: int | None = None
    next_frame_id: int | None = None


@dataclass(slots=True)
class Frame:
    frame_id: int
    parent_frame_id: int
    depth: int
    callsite: int
    target: int
    start_idx: int
    end_idx: int | None = None
    ret_src: int | None = None
    return_to_observed: int | None = None
    closed_by: str = ""


@dataclass(slots=True)
class FoldedItem:
    repeat: int
    seq: list[Event]


@dataclass(slots=True)
class DynamicBlock:
    """
    Bloco reconstruído dinamicamente a partir de duas transferências consecutivas.

    incoming_event transfere a execução para start. A execução segue por
    instruções não registradas até exit_event, em end.

    Quando um short JCC tomado cai diretamente sobre outra instrução de
    controle, os dois blocos exatos podem ser unidos. Nesse caso, o JCC aparece
    em internal_bridges e exit_event passa a ser a branch escondida.
    """
    block_id: int
    frame_id: int
    depth: int
    start: int | None
    end: int
    incoming_event: Event
    exit_event: Event
    entry_mode: str
    entry_confidence: str
    segments: list[tuple[int | None, int]] = field(default_factory=list)
    internal_bridges: list[Event] = field(default_factory=list)
    exact_block_ids: list[int] = field(default_factory=list)
    name: str = ""


@dataclass(slots=True)
class FoldedBlockItem:
    repeat: int
    seq: list[DynamicBlock]



# ---------------------------------------------------------------------------
# x64dbg .trace64 ingestion
# ---------------------------------------------------------------------------
TRACE64_REG_INDEX = {
    "rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7,
    "r8":8,"r9":9,"r10":10,"r11":11,"r12":12,"r13":13,"r14":14,"r15":15,
    "rip":16,"rflags":17,
}
TRACE64_GPRS = tuple(k for k in TRACE64_REG_INDEX if k not in {"rip","rflags"})

@dataclass(slots=True)
class Trace64Record:
    """Compact every-step snapshot.

    V10 built a fresh ``dict[str, int]`` for all ~18 registers on every raw
    instruction even though only the two most recent records per TID survive
    until control-event extraction.  A fixed tuple is substantially cheaper to
    allocate and retain.  Event.regs is materialized only for control events.
    """
    idx: int
    tid: int
    opcode: bytes
    state: tuple[int, ...]

    def reg(self, name: str) -> int:
        pos = TRACE64_REG_INDEX.get(name.lower())
        if pos is None or pos >= len(self.state):
            return 0
        return self.state[pos]

    @property
    def rip(self) -> int:
        return self.reg("rip")

    @property
    def rflags(self) -> int:
        return self.reg("rflags")


TRACE64_STATE_WIDTH = max(TRACE64_REG_INDEX.values()) + 1
CSV_EVENT_REGS = ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsp")


def _record_state_from_mapping(regs: dict[str, int], rip: int, rflags: int) -> tuple[int, ...]:
    state = [0] * TRACE64_STATE_WIDTH
    for name, pos in TRACE64_REG_INDEX.items():
        if name == "rip":
            state[pos] = rip
        elif name == "rflags":
            state[pos] = rflags
        else:
            state[pos] = int(regs.get(name, 0)) & ((1 << 64) - 1)
    return tuple(state)


class Trace64Reader:
    def __init__(self, path: Path):
        self.path = path
        self.header = {}

    def __iter__(self):
        with self.path.open("rb") as f:
            if f.read(4) != b"TRAC":
                raise ValueError("not a .trace64 file (missing TRAC)")
            hb = f.read(4)
            if len(hb) != 4:
                raise ValueError("truncated trace header")
            hlen = struct.unpack("<I", hb)[0]
            self.header = json.loads(f.read(hlen).decode("utf-8", "replace"))
            if str(self.header.get("arch", "")).lower() != "x64":
                raise ValueError(f"expected x64 trace, got {self.header.get('arch')!r}")
            if self.header.get("compression") not in ("", None):
                raise ValueError("compressed trace64 unsupported")

            # x64dbg encodes register deltas against the previous trace record.
            # Keep that stream state global exactly as the file format does;
            # per-TID successor matching happens later in load_control_events().
            state: list[int] = []
            tid = 0
            idx = 0
            unpack_q = struct.Struct("<Q").unpack
            unpack_i = struct.Struct("<I").unpack
            while True:
                b = f.read(1)
                if not b:
                    break
                typ = b[0]
                if typ >= 0x80:
                    szb = f.read(4)
                    if len(szb) != 4:
                        raise ValueError("truncated user block")
                    f.seek(unpack_i(szb)[0], 1)
                    continue
                if typ != 0:
                    raise ValueError(f"unsupported block type 0x{typ:02X}")
                h = f.read(3)
                if len(h) != 3:
                    raise ValueError("truncated instruction block")
                rc, mc, packed = struct.unpack("BBB", h)
                if packed & 0x80:
                    raw_tid = f.read(4)
                    if len(raw_tid) != 4:
                        raise ValueError("truncated TID field")
                    tid = unpack_i(raw_tid)[0]

                opcode = f.read(packed & 0x0F)
                rel = f.read(rc)
                abspos: list[int] = []
                last = -1
                for i, r in enumerate(rel):
                    pos = r if i == 0 else last + 1 + r
                    abspos.append(pos)
                    last = pos
                if abspos:
                    mx = max(abspos)
                    if len(state) <= mx:
                        state.extend([0] * (mx + 1 - len(state)))
                    for pos in abspos:
                        raw_v = f.read(8)
                        if len(raw_v) != 8:
                            raise ValueError("truncated register value")
                        state[pos] = unpack_q(raw_v)[0]

                # Calltree only needs control/register state.  Skip trace memory
                # arrays without materializing address/value Python lists.
                mflags = f.read(mc)
                if len(mflags) != mc:
                    raise ValueError("truncated memory flags")
                f.seek(16 * mc, 1)  # addresses + old data
                changed_mem = sum(1 for fl in mflags if not (fl & 1))
                f.seek(8 * changed_mem, 1)  # new data

                if len(state) < TRACE64_STATE_WIDTH:
                    state.extend([0] * (TRACE64_STATE_WIDTH - len(state)))
                yield Trace64Record(idx, tid, opcode, tuple(state[:TRACE64_STATE_WIDTH]))
                idx += 1


class HTraceReader:
    """Adapt validated HyperDbg HTRACE snapshots to the common record contract."""
    def __init__(self, path: Path):
        self.path = path
        self.header = {}

    def __iter__(self):
        try:
            from tools.validate_htrace_v1 import iter_records
        except ImportError:
            from validate_htrace_v1 import iter_records
        for item in iter_records(self.path):
            self.header.setdefault("target_base", item.get("target_base"))
            raw_regs = list(item["regs"])
            mapped = {name: raw_regs[index] for index, name in enumerate(TRACE64_GPRS)}
            logical = int(item["logical_rflags"])
            yield Trace64Record(
                int(item["sequence"]), int(item["tid"]), bytes(item["opcode"]),
                _record_state_from_mapping(mapped, int(item["rip"]), logical),
            )


class RKTraceReader:
    """Adapt RKTRACE V1/V2 PRE_STATE records to the common reader contract."""
    def __init__(self, path: Path):
        self.path = path
        self.header = {}

    def __iter__(self):
        try:
            from tools.trace_common import RKTraceReader as CommonRKTraceReader
        except ImportError:
            from trace_common import RKTraceReader as CommonRKTraceReader
        for item in CommonRKTraceReader(self.path):
            regs = dict(item.regs)
            yield Trace64Record(
                int(item.seq), int(item.tid), bytes(item.opcode),
                _record_state_from_mapping(regs, int(item.rip), int(item.logical_rflags)),
            )


class Trace64Disassembler:
    """One cache entry stores both disassembly and decoded instruction size."""
    def __init__(self):
        self.cache: dict[tuple[int, bytes], tuple[str, int]] = {}
        self.ctx = None
        self.Instruction = None
        self.error = ""
        try:
            from triton import TritonContext, ARCH, Instruction
            self.ctx = TritonContext()
            self.ctx.setArchitecture(ARCH.X86_64)
            self.Instruction = Instruction
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"

    @property
    def available(self):
        return self.ctx is not None

    def decode_info(self, rec: Trace64Record) -> tuple[str, int]:
        key = (rec.rip, rec.opcode)
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        if not self.available:
            raise RuntimeError("Triton is required for binary trace disassembly: " + self.error)
        inst = self.Instruction()
        inst.setAddress(rec.rip)
        inst.setOpcode(rec.opcode)
        if hasattr(self.ctx, "disassembly"):
            self.ctx.disassembly(inst)
        else:
            for r in TRACE64_GPRS:
                self.ctx.setConcreteRegisterValue(getattr(self.ctx.registers, r), rec.reg(r))
            self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, rec.rip)
            try:
                self.ctx.setConcreteRegisterValue(self.ctx.registers.eflags, rec.rflags & 0xFFFFFFFF)
            except Exception:
                pass
            self.ctx.processing(inst)
        text = str(inst).strip()
        text = re.sub(r"^0x[0-9A-Fa-f]+:\s*", "", text)
        text = re.sub(r"^[0-9A-Fa-f]+:\s*", "", text)
        text = re.sub(r"\s+", " ", text).strip()
        out = (text, int(inst.getSize()))
        self.cache[key] = out
        return out

    def decode(self, rec: Trace64Record) -> str:
        return self.decode_info(rec)[0]

    def size(self, rec: Trace64Record) -> int:
        return self.decode_info(rec)[1]


def _compact_event_regs(rec: Trace64Record, target_reg: str = "") -> dict[str, int]:
    names = list(CSV_EVENT_REGS)
    if target_reg and target_reg in TRACE64_REG_INDEX and target_reg not in names:
        names.append(target_reg)
    return {name: rec.reg(name) for name in names}


def _rss_kb() -> int:
    try:
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except Exception:
        return 0


def _looks_like_control_opcode(opcode: bytes) -> bool:
    """Cheap conservative x86-64 control-transfer prefilter.

    This avoids invoking Triton for every raw step.  It intentionally returns
    True for all encodings used by CALL/JMP/RET/Jcc supported by INS_RE.  False
    positives are harmless because Triton performs the authoritative decode.
    """
    if not opcode:
        return False
    i = 0
    # Legacy/segment/size/REP prefixes plus REX.  Multiple prefixes are legal.
    prefixes = {0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67}
    while i < len(opcode):
        b = opcode[i]
        if b in prefixes or 0x40 <= b <= 0x4F:
            i += 1
            continue
        break
    if i >= len(opcode):
        return False
    b = opcode[i]
    if b in {0xE8, 0xE9, 0xEB, 0xC2, 0xC3, 0xCA, 0xCB, 0xE3}:
        return True
    if 0x70 <= b <= 0x7F:
        return True
    if b == 0x0F and i + 1 < len(opcode) and 0x80 <= opcode[i + 1] <= 0x8F:
        return True
    if b == 0xFF:
        # FF /2,/3 = CALL, /4,/5 = JMP.  Need the ModRM byte.
        if i + 1 >= len(opcode):
            return True
        reg = (opcode[i + 1] >> 3) & 7
        return reg in {2, 3, 4, 5}
    return False


def load_trace64_events(
    path: Path,
    reader_cls=Trace64Reader,
    *,
    tid_filter: int | None = None,
    progress_every: int = 0,
) -> list[Event]:
    """Build control-transfer events directly from an every-step trace.

    ``actual_next_rip`` is the next instruction of the same TID.  V11 uses a
    byte-level control-opcode prefilter so Triton is not invoked for every
    ordinary arithmetic/memory instruction in the trace.
    """
    dis = Trace64Disassembler()
    if not dis.available:
        raise RuntimeError("binary trace mode needs Triton: " + dis.error)
    pending: dict[int, tuple[Trace64Record, Trace64Record | None]] = {}
    events: list[Event] = []
    control_re = re.compile(r"^(?:call|ret|jmp|j[a-z]+)\b", re.I)
    t0 = time.perf_counter()
    raw_count = 0
    decode_candidates = 0

    def finish(rec: Trace64Record, nxt: Trace64Record | None, prior: Trace64Record | None = None):
        nonlocal decode_candidates
        if not _looks_like_control_opcode(rec.opcode):
            return None
        decode_candidates += 1
        ins, ins_size = dis.decode_info(rec)
        if not control_re.match(ins):
            return None
        im = INS_RE.search(ins)
        if not im:
            return None
        mn = im.group("mnem").lower()
        op = (im.group("op") or "").strip().rstrip(",")
        opl = op.lower()
        target_reg = opl if opl in INDIRECT_REGS else ""
        ev = Event(
            idx=rec.idx,
            raw="",  # reconstructed lazily by write_events_csv; don't retain a giant duplicate string
            src=rec.rip,
            ins=ins,
            regs=_compact_event_regs(rec, target_reg),
            opcode=rec.opcode,
        )
        ev.mnem = mn
        ev.op = op
        ev.target_reg = target_reg
        ev.tid = rec.tid
        ev.rflags = rec.rflags
        ev.actual_next_rip = None if nxt is None else nxt.rip

        if mn == "ret":
            ev.ret_to = ev.actual_next_rip
            ev.target = ev.actual_next_rip
            ev.resolved = ev.actual_next_rip
        elif target_reg:
            # next same-thread RIP is the authoritative dynamic target.
            ev.resolved = ev.actual_next_rip
            ev.target = ev.actual_next_rip
        else:
            static = norm_addr(opl)
            ev.target = static
            ev.resolved = static
            if mn == "call" and ev.actual_next_rip is not None:
                # Dynamic successor wins even if disassembly spelling is odd.
                ev.resolved = ev.actual_next_rip
                ev.target = ev.actual_next_rip

        if mn in COND_MNEMS:
            ev.branchdest = ev.target
            if nxt is not None and ev.target is not None:
                ev.explicit_taken = nxt.rip == ev.target
                fall = (rec.rip + ins_size) & ((1 << 64) - 1)
                ev.brtrue = ev.target
                ev.brfalse = fall
            # Only JCCs need the immediately preceding instruction for the
            # narrow algebraic flag-writer proof.
            if prior is not None:
                try:
                    classify_jcc_from_immediate_flag_writer(ev, dis.decode(prior))
                except Exception:
                    pass
        return ev

    for cur in reader_cls(path):
        raw_count += 1
        if progress_every and raw_count % progress_every == 0:
            elapsed = time.perf_counter() - t0
            print(
                f"[LOAD] raw={raw_count} control={len(events)} "
                f"decode_candidates={decode_candidates} cache={len(dis.cache)} "
                f"rss_kb={_rss_kb()} elapsed={elapsed:.1f}s"
            )
        if tid_filter is not None and cur.tid != tid_filter:
            continue
        item = pending.get(cur.tid)
        if item is not None:
            prev, prior = item
            ev = finish(prev, cur, prior)
            if ev is not None:
                events.append(ev)
            pending[cur.tid] = (cur, prev)
        else:
            pending[cur.tid] = (cur, None)

    for prev, prior in pending.values():
        ev = finish(prev, None, prior)
        if ev is not None:
            events.append(ev)
    events.sort(key=lambda e: e.idx)
    return events

def parse_event(idx: int, line: str) -> Event | None:
    new_match = NEW_LINE_RE.match(line)
    legacy_match = None if new_match else LEGACY_LINE_RE.match(line)
    if not new_match and not legacy_match:
        return None

    m = new_match or legacy_match
    src = norm_addr(m.group("src"))
    if src is None:
        return None

    ins = (m.group("ins") or "").strip()
    regs = parse_regs(line if new_match else m.group("regs"))
    ev = Event(idx=idx, raw=line.rstrip("\n"), src=src, ins=ins, regs=regs)

    if new_match:
        ev.label = parse_bracket_field(line, " label=[", "] comment=[")
        ev.comment = parse_bracket_field(line, " comment=[", "] ins=[")
        ev.dst_label = parse_bracket_field(line, " dst_label=[", "] dst_comment=[")
        ev.dst_comment = parse_bracket_field(line, " dst_comment=[", "] iscond=")
        ev.branchdest = parse_hex_field(line, "branchdest")
        taken = parse_int_field(line, "taken")
        ev.explicit_taken = None if taken is None else bool(taken)
        ev.brtrue = parse_hex_field(line, "brtrue")
        ev.brfalse = parse_hex_field(line, "brfalse")
        ev.ret_to = parse_hex_field(line, "ret_to")
        ev.tid = parse_int_field(line, "tid")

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

    # Em RET, o formato novo fornece o topo real da stack. Mantemos isso como
    # alvo resolvido, sem alterar a lógica de frames baseada em CALL/RET.
    if ev.mnem == "ret" and ev.ret_to is not None:
        ev.target = ev.ret_to
        ev.resolved = ev.ret_to

    # Nomes de destino no formato novo do x64dbg. Para saltos indiretos,
    # branchdest/dst_* podem estar contaminados; o comentário no registrador
    # é a fonte confiável, por exemplo:
    #   comment=[rax:obf_block_1_entry_real] ins=[jmp rax] rax=142F79E86
    if ev.target_reg:
        m_name = re.search(
            rf"(?:^|[\s,;]){re.escape(ev.target_reg)}\s*:\s*([^\s,;]+)",
            ev.comment,
            re.IGNORECASE,
        )
        if m_name:
            ev.target_name = m_name.group(1).strip()
    elif ev.resolved is not None:
        # Em CALL/JMP/JCC diretos, dst_label/dst_comment descrevem o alvo
        # imediato e podem ser usados com segurança.
        ev.target_name = (ev.dst_label or ev.dst_comment).strip()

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


def annotate_observed_successors(events: list[Event]) -> None:
    """
    Anota a próxima transferência registrada no log.

    O trace contém apenas instruções de controle. Portanto:

        ev.resolved  = endereço para onde a instrução atual transferiu o fluxo
        ev.next_src  = endereço da próxima instrução de controle observada

    Exemplo:
        142CD1D52 jmp rax -> 142D30ECC
        próxima branch observada em 142D30FD8

    Isso significa que a execução entrou em 142D30ECC e percorreu instruções
    comuns até encontrar a branch em 142D30FD8. Não significa que o salto foi
    diretamente para 142D30FD8.
    """
    for i, ev in enumerate(events):
        if i + 1 >= len(events):
            continue
        nxt = events[i + 1]
        ev.next_idx = nxt.idx
        ev.next_src = nxt.src
        ev.next_frame_id = nxt.frame_id_before



def logical_events(events: list[Event]) -> list[Event]:
    """Remove somente os eventos já absorvidos por macros opacas."""
    hidden_kinds = {
        "OPAQUE_RET_STUB",
        "OPAQUE_JUMP_CHAIN",
        "OPAQUE_JUMP_CHAIN_TARGET",
    }
    return [ev for ev in events if ev.kind not in hidden_kinds]


def effective_target(ev: Event) -> int | None:
    if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
        return ev.chain_target
    return ev.resolved


def direct_branch_size(ev: Event) -> int | None:
    """
    Estima apenas tamanhos que podem ser deduzidos do formato x86-64 usado no
    trace. É suficiente para marcar o fallthrough de JCC direto.
    """
    target = ev.resolved
    if target is None:
        return None

    if ev.mnem in COND_MNEMS:
        disp8 = target - (ev.src + 2)
        return 2 if -128 <= disp8 <= 127 else 6

    if ev.mnem == "jmp" and not ev.target_reg:
        disp8 = target - (ev.src + 2)
        return 2 if -128 <= disp8 <= 127 else 5

    if ev.mnem == "call" and not ev.target_reg:
        return 5

    return None


def conditional_outcome(ev: Event, next_branch_src: int) -> str:
    """
    Classifica o caminho observado de um JCC sem fingir certeza quando alvo e
    fallthrough já reconvergiram antes da próxima branch.
    """
    if ev.mnem not in COND_MNEMS or ev.resolved is None:
        return "NOT_CONDITIONAL"

    if ev.explicit_taken is True:
        return "TAKEN"
    if ev.explicit_taken is False:
        return "NOT_TAKEN"

    size = direct_branch_size(ev)
    if size is None:
        return "UNKNOWN"
    fallthrough = ev.src + size
    target = ev.resolved

    if next_branch_src == target:
        return "TAKEN"

    if target > ev.src:
        if fallthrough <= next_branch_src < target:
            return "NOT_TAKEN"
        if next_branch_src >= target:
            return "TAKEN_OR_RECONVERGED"
    else:
        if target <= next_branch_src < ev.src:
            return "TAKEN"
        if next_branch_src >= fallthrough:
            return "NOT_TAKEN"

    return "UNKNOWN"


def observed_entry(
    incoming: Event,
    terminal: Event,
    ret_frames_by_idx: dict[int, Frame],
) -> tuple[int | None, str, str]:
    """Retorna (entrada, modo, confiança) do bloco após incoming."""
    target = effective_target(incoming)

    if incoming.mnem in COND_MNEMS:
        outcome = conditional_outcome(incoming, terminal.src)
        if outcome == "TAKEN":
            return target, "JCC_TAKEN", "exact"
        size = direct_branch_size(incoming)
        if outcome == "NOT_TAKEN" and size is not None:
            return incoming.src + size, "JCC_FALLTHROUGH", "estimated_instruction_size"
        if outcome == "TAKEN_OR_RECONVERGED":
            return target, "JCC_TARGET_OR_RECONVERGED", "ambiguous"
        return None, "JCC_UNKNOWN", "unknown"

    if incoming.mnem == "ret":
        if incoming.ret_to is not None:
            return incoming.ret_to, "RET_TO_LOGGED_STACK_TOP", "exact"
        fr = ret_frames_by_idx.get(incoming.idx)
        if fr is not None:
            # Todos os CALL reais reconhecidos pelo parser são diretos no log.
            return fr.callsite + 5, "RET_TO_CALLSITE_PLUS_5", "estimated_instruction_size"
        return None, "RET_TARGET_UNKNOWN", "unknown"

    if target is not None:
        if incoming.kind == "CALL_RET_TRAMPOLINE":
            return target, "OPAQUE_CHAIN_TARGET", "exact"
        if incoming.mnem == "call":
            return target, "CALL_TARGET", "exact"
        if incoming.mnem == "jmp":
            return target, "JMP_TARGET", "exact"

    return None, "UNKNOWN_ENTRY", "unknown"


def infer_target_labels(events: list[Event]) -> dict[int, str]:
    """
    Coleta nomes de destinos observados no próprio log.

    Prioridades:
      - jmp/call indireto: anotação do registrador no comentário
        (ex.: rax:obf_block_1_entry_real);
      - branch direta: dst_label, depois dst_comment.

    O primeiro nome não vazio para cada endereço é preservado.
    """
    labels: dict[int, str] = {}
    for ev in events:
        target = effective_target(ev)
        name = ev.target_name.strip()
        if target is None or not name:
            continue
        labels.setdefault(target, name)
    return labels


def apply_target_labels(
    events: list[Event],
    explicit_labels: dict[int, str] | None = None,
) -> dict[int, str]:
    """Une nomes inferidos e --block-label, com o explícito tendo precedência."""
    labels = infer_target_labels(events)
    labels.update(explicit_labels or {})
    for ev in events:
        target = effective_target(ev)
        if target is not None and target in labels:
            ev.target_name = labels[target]
    return labels


def parse_block_labels(items: list[str]) -> dict[int, str]:
    labels: dict[int, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"invalid --block-label {item!r}; use ADDRESS=NAME")
        raw_addr, name = item.split("=", 1)
        addr = norm_addr(raw_addr)
        name = name.strip()
        if addr is None or not name:
            raise ValueError(f"invalid --block-label {item!r}; use ADDRESS=NAME")
        labels[addr] = name
    return labels


def build_dynamic_blocks(
    events: list[Event],
    frames: list[Frame],
    labels: dict[int, str] | None = None,
) -> list[DynamicBlock]:
    """
    Reconstrói blocos do caminho executado.

    Regra exata:
        target(evento i) .. src(evento i+1)

    Regra de união usada para o padrão observado no driver:
        bloco termina em short JCC tomado
        alvo do JCC é exatamente a próxima instrução de controle
        => o JCC vira ponte interna e a branch no alvo vira o terminador real.

    Isso transforma:
        #4 jmp rax -> 142D30ECC
        #5 142D30FD8 jnb -> 142D30FCE
        #6 142D30FCE jmp -> 142D30FDF
    em:
        block 142D30ECC..142D30FCE, internal=#5, exit=#6
    """
    labels = labels or {}
    logical = logical_events(events)
    ret_frames_by_idx = {
        fr.end_idx: fr for fr in frames
        if fr.closed_by == "ret" and fr.end_idx is not None
    }

    exact: list[DynamicBlock] = []
    for exact_id, (incoming, terminal) in enumerate(zip(logical, logical[1:])):
        start, mode, confidence = observed_entry(incoming, terminal, ret_frames_by_idx)
        block = DynamicBlock(
            block_id=exact_id,
            frame_id=terminal.frame_id_before,
            depth=terminal.depth_before,
            start=start,
            end=terminal.src,
            incoming_event=incoming,
            exit_event=terminal,
            entry_mode=mode,
            entry_confidence=confidence,
            segments=[(start, terminal.src)],
            exact_block_ids=[exact_id],
        )
        exact.append(block)

    merged: list[DynamicBlock] = []
    i = 0
    while i < len(exact):
        cur = exact[i]
        i += 1

        while i < len(exact):
            bridge = cur.exit_event
            nxt = exact[i]
            can_fold_hidden_target = (
                bridge.kind == "PAD_NEAR_JCC"
                and bridge.mnem in COND_MNEMS
                and bridge.resolved is not None
                and conditional_outcome(bridge, nxt.exit_event.src) == "TAKEN"
                and nxt.incoming_event.idx == bridge.idx
                and nxt.start == bridge.resolved
                and nxt.start == nxt.end
                and nxt.frame_id == cur.frame_id
            )
            if not can_fold_hidden_target:
                break

            cur.internal_bridges.append(bridge)
            cur.segments.extend(nxt.segments)
            cur.exact_block_ids.extend(nxt.exact_block_ids)
            cur.end = nxt.end
            cur.exit_event = nxt.exit_event
            i += 1

        if cur.start in labels:
            cur.name = labels[cur.start]
        elif cur.internal_bridges:
            cur.name = f"hidden_jump_block_{fmt_addr(cur.start)}"
        elif cur.start is not None:
            cur.name = f"block_{fmt_addr(cur.start)}"
        else:
            cur.name = f"block_unknown_{cur.block_id}"
        merged.append(cur)

    # IDs compactos após a união.
    for block_id, block in enumerate(merged):
        block.block_id = block_id
    return merged


def block_sig(block: DynamicBlock) -> tuple:
    return (
        block.start,
        block.end,
        block.exit_event.src,
        block.exit_event.mnem,
        block.exit_event.op.lower(),
        effective_target(block.exit_event),
        tuple((x.src, x.mnem, x.resolved) for x in block.internal_bridges),
    )


def _fold_repeat_ranges(sigs: list[tuple], min_repeats: int, max_seq_len: int) -> list[tuple[int, int, int]]:
    """Exact greedy fold with cheap endpoint rejection before slicing.

    The V10 algorithm is surprisingly efficient once a candidate repeat exists
    because Python performs slice copies/comparisons in C.  V11 preserves that
    fast path but avoids creating slices for lengths whose first/last elements
    already prove they cannot repeat.
    """
    out: list[tuple[int, int, int]] = []
    n = len(sigs)
    i = 0
    while i < n:
        best_len = 0
        best_rep = 0
        max_l = min(max_seq_len, (n - i) // min_repeats if min_repeats else max_seq_len)
        for length in range(1, max_l + 1):
            # max_l guarantees at least min_repeats copies fit.  Reject the
            # overwhelming majority of lengths without allocating a slice.
            if sigs[i] != sigs[i + length]:
                continue
            if sigs[i + length - 1] != sigs[i + 2 * length - 1]:
                continue
            seq = sigs[i:i + length]
            rep = 1
            while (
                i + (rep + 1) * length <= n
                and sigs[i + rep * length:i + (rep + 1) * length] == seq
            ):
                rep += 1
            if rep >= min_repeats:
                coverage = rep * length
                best_coverage = best_rep * best_len
                if coverage > best_coverage or (coverage == best_coverage and length > best_len):
                    best_len = length
                    best_rep = rep
        if best_len:
            out.append((best_rep, i, best_len))
            i += best_len * best_rep
        else:
            out.append((1, i, 1))
            i += 1
    return out



def fold_repeated_blocks(
    blocks: list[DynamicBlock],
    min_repeats: int = 3,
    max_seq_len: int = 64,
) -> list[FoldedBlockItem]:
    sigs = [block_sig(x) for x in blocks]
    return [
        FoldedBlockItem(rep, blocks[start:start + length])
        for rep, start, length in _fold_repeat_ranges(sigs, min_repeats, max_seq_len)
    ]

def format_transfer(ev: Event) -> str:
    target = effective_target(ev)
    reg = f" ({ev.target_reg})" if ev.target_reg else ""
    name = f" [{ev.target_name}]" if ev.target_name else ""
    shown_kind = "CALL_RET_OPAQUE_JUMP" if ev.kind == "CALL_RET_TRAMPOLINE" else ev.kind
    pred = ""
    if ev.predicate_constant is not None:
        pred = f" [ALG_CONST_{'TRUE' if ev.predicate_constant else 'FALSE'}]"
    elif ev.observed_profile:
        pred = f" [{ev.observed_profile}]"
    return (
        f"#{ev.idx} {fmt_addr(ev.src)} {ev.mnem} {ev.op} "
        f"[{shown_kind}] -> {fmt_addr(target)}{name}{reg}{pred}"
    )


def format_block_header(block: DynamicBlock) -> str:
    return (
        f"B{block.block_id:04d} {block.name} "
        f"start={fmt_addr(block.start) or '?'} end={fmt_addr(block.end)} "
        f"entry={block.entry_mode}/{block.entry_confidence}"
    )


def write_blocks_txt(path: Path, blocks: list[DynamicBlock]) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write(
            "DYNAMIC BLOCK PATH\n"
            "Cada bloco representa o código executado após uma transferência "
            "até a próxima instrução de controle. Short JCC tomado que cai "
            "diretamente sobre outra branch é mostrado como ponte interna.\n\n"
        )
        for block in blocks:
            f.write(
                f"d{block.depth} f{block.frame_id} {format_block_header(block)}\n"
            )
            f.write(f"  entered_by: {format_transfer(block.incoming_event)}\n")
            for seg_start, seg_end in block.segments:
                f.write(
                    f"  segment: {fmt_addr(seg_start) or '?'}..{fmt_addr(seg_end)}\n"
                )
            for bridge in block.internal_bridges:
                outcome = conditional_outcome(bridge, bridge.resolved or bridge.src)
                f.write(
                    f"  internal_short: {format_transfer(bridge)} outcome={outcome}\n"
                )
            f.write(f"  exits_with: {format_transfer(block.exit_event)}\n\n")


def write_blocks_csv(path: Path, blocks: list[DynamicBlock]) -> None:
    cols = [
        "block_id", "name", "frame_id", "depth", "start", "end",
        "entry_mode", "entry_confidence", "incoming_idx", "incoming_src",
        "incoming_kind", "exit_idx", "exit_src", "exit_mnem", "exit_op",
        "exit_kind", "exit_target", "segments", "internal_bridges",
        "exact_block_ids",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for b in blocks:
            w.writerow({
                "block_id": b.block_id,
                "name": b.name,
                "frame_id": b.frame_id,
                "depth": b.depth,
                "start": fmt_addr(b.start),
                "end": fmt_addr(b.end),
                "entry_mode": b.entry_mode,
                "entry_confidence": b.entry_confidence,
                "incoming_idx": b.incoming_event.idx,
                "incoming_src": fmt_addr(b.incoming_event.src),
                "incoming_kind": b.incoming_event.kind,
                "exit_idx": b.exit_event.idx,
                "exit_src": fmt_addr(b.exit_event.src),
                "exit_mnem": b.exit_event.mnem,
                "exit_op": b.exit_event.op,
                "exit_kind": b.exit_event.kind,
                "exit_target": fmt_addr(effective_target(b.exit_event)),
                "segments": ";".join(
                    f"{fmt_addr(a) or '?'}..{fmt_addr(z)}" for a, z in b.segments
                ),
                "internal_bridges": ";".join(str(x.idx) for x in b.internal_bridges),
                "exact_block_ids": ";".join(str(x) for x in b.exact_block_ids),
            })


def write_block_calltree_verbose(
    path: Path,
    blocks: list[DynamicBlock],
    frames: list[Frame],
    max_blocks_per_frame: int = 240,
    fold_repeats: bool = True,
    min_repeat: int = 3,
    max_seq_len: int = 64,
) -> None:
    children = defaultdict(list)
    for fr in frames:
        children[fr.parent_frame_id].append(fr)

    by_frame = defaultdict(list)
    for block in blocks:
        by_frame[block.frame_id].append(block)

    def emit_block(f, block: DynamicBlock, pad: str) -> None:
        f.write(f"{pad}{format_block_header(block)}\n")
        f.write(f"{pad}  entered_by {format_transfer(block.incoming_event)}\n")
        for seg_start, seg_end in block.segments:
            f.write(
                f"{pad}  segment {fmt_addr(seg_start) or '?'}..{fmt_addr(seg_end)}\n"
            )
        for bridge in block.internal_bridges:
            f.write(
                f"{pad}  internal_short {format_transfer(bridge)} outcome=TAKEN\n"
            )
        f.write(f"{pad}  exits_with {format_transfer(block.exit_event)}\n")

    with path.open("w", encoding="utf-8") as f:
        f.write(
            "BLOCK-AWARE CALL TREE\n"
            "Frames vêm apenas de CALL/RET reais; JMPs formam blocos dentro "
            "do frame.\n\n"
        )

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
                    f.write(
                        f" ret={fmt_addr(fr.ret_src)} "
                        f"next_obs={fmt_addr(fr.return_to_observed)}"
                    )
                f.write("\n")

            frame_blocks = by_frame.get(fr.frame_id, [])
            if fold_repeats:
                items = fold_repeated_blocks(
                    frame_blocks,
                    min_repeats=min_repeat,
                    max_seq_len=max_seq_len,
                )
            else:
                items = [FoldedBlockItem(1, [x]) for x in frame_blocks]

            shown = 0
            for item in items:
                if shown >= max_blocks_per_frame:
                    remaining = len(frame_blocks) - shown
                    f.write(f"{pad}  ... {remaining} more blocks in this frame\n")
                    break
                if item.repeat > 1:
                    f.write(
                        f"{pad}  [REPEAT x{item.repeat}] block sequence "
                        f"len={len(item.seq)} coverage={item.repeat * len(item.seq)}\n"
                    )
                    for block in item.seq:
                        emit_block(f, block, pad + "    ")
                    shown += item.repeat * len(item.seq)
                else:
                    emit_block(f, item.seq[0], pad + "  ")
                    shown += 1

            for child in children.get(fr.frame_id, []):
                rec(child, indent + 1)

        rec(frames[0])


# ---------------------------------------------------------------------------
# Human-readable chronological call tree + interactive graph exports
# ---------------------------------------------------------------------------

GRAPHML_NS = "http://graphml.graphdrawing.org/xmlns"
Y_NS = "http://www.yworks.com/xml/graphml"
ET.register_namespace("", GRAPHML_NS)
ET.register_namespace("y", Y_NS)


def qn(ns: str, tag: str) -> str:
    return f"{{{ns}}}{tag}"


def stable_block_node_id(block: DynamicBlock) -> str:
    """Stable enough across re-runs of the same trace/build for manual notes."""
    start = fmt_addr(block.start) if block.start is not None else "UNKNOWN"
    # exit src is more stable than dynamic block_id when parser folding changes.
    return f"B_F{block.frame_id}_{start}_{fmt_addr(block.exit_event.src)}"


def stable_frame_node_id(frame_id: int) -> str:
    return f"F{frame_id}"


def generic_block_name(name: str) -> bool:
    return name.startswith("block_") or name.startswith("hidden_jump_block_")


def block_short_label(block: DynamicBlock, count: int = 1) -> str:
    title = block.name if block.name and not generic_block_name(block.name) else f"BLOCK {fmt_addr(block.start) or '?'}"
    if block.start == block.end:
        span = fmt_addr(block.start) or "?"
    else:
        span = f"{fmt_addr(block.start) or '?'}..{fmt_addr(block.end)}"
    exit_ev = block.exit_event
    target = effective_target(exit_ev)
    suffix = f" x{count}" if count > 1 else ""
    return (
        f"{title}{suffix}\n"
        f"{span}\n"
        f"{fmt_addr(exit_ev.src)}  {exit_ev.mnem} {exit_ev.op}"
        + (f" -> {fmt_addr(target)}" if target is not None else "")
    )


def branch_outcome_for_transition(src_block: DynamicBlock, dst_block: DynamicBlock) -> str:
    ev = src_block.exit_event
    if ev.mnem not in COND_MNEMS:
        return ""
    # The next block was explicitly reconstructed from this incoming event.
    if dst_block.incoming_event.idx == ev.idx:
        if dst_block.entry_mode == "JCC_TAKEN":
            return "TAKEN"
        if dst_block.entry_mode == "JCC_FALLTHROUGH":
            return "NOT_TAKEN"
        if dst_block.entry_mode == "JCC_TARGET_OR_RECONVERGED":
            return "TARGET_OR_RECONVERGED"
    if ev.explicit_taken is not None:
        return "TAKEN" if ev.explicit_taken else "NOT_TAKEN"
    return ""


def flow_edge_label(src_block: DynamicBlock, dst_block: DynamicBlock) -> str:
    ev = src_block.exit_event
    target = effective_target(ev)
    outcome = branch_outcome_for_transition(src_block, dst_block)
    display_mnem = "OPAQUE_CHAIN" if ev.kind == "CALL_RET_TRAMPOLINE" else ev.mnem.upper()
    parts = [display_mnem]
    if ev.target_reg:
        parts.append(ev.target_reg.upper())
    if outcome:
        parts.append(outcome)
    if ev.predicate_constant is not None:
        parts.append("ALG_CONST_TRUE" if ev.predicate_constant else "ALG_CONST_FALSE")
    elif ev.observed_profile:
        parts.append(ev.observed_profile)
    if target is not None:
        parts.append(f"→ {fmt_addr(target)}")
    return " ".join(parts)


def chronological_frame_items(frame: Frame, blocks_by_frame, children_by_parent):
    """Interleave parent blocks and child frames by trace index."""
    items = []
    for b in blocks_by_frame.get(frame.frame_id, []):
        items.append((b.exit_event.idx, 0, "block", b))  # block first on same CALL idx
    for child in children_by_parent.get(frame.frame_id, []):
        items.append((child.start_idx, 1, "frame", child))
    items.sort(key=lambda x: (x[0], x[1]))
    return items


def write_block_calltree_chronological(
    path: Path,
    blocks: list[DynamicBlock],
    frames: list[Frame],
    max_blocks_per_frame: int = 240,
) -> None:
    children = defaultdict(list)
    for fr in frames:
        if fr.frame_id != 0:
            children[fr.parent_frame_id].append(fr)
    for xs in children.values():
        xs.sort(key=lambda fr: fr.start_idx)

    by_frame = defaultdict(list)
    for block in blocks:
        by_frame[block.frame_id].append(block)
    for xs in by_frame.values():
        xs.sort(key=lambda b: b.exit_event.idx)

    def frame_ret_target(fr: Frame) -> int | None:
        for b in reversed(by_frame.get(fr.frame_id, [])):
            if fr.end_idx is not None and b.exit_event.idx == fr.end_idx and b.exit_event.mnem == "ret":
                return effective_target(b.exit_event)
        return None

    def emit_block(f, block: DynamicBlock, pad: str, next_block: DynamicBlock | None) -> None:
        name = ""
        if block.name and not generic_block_name(block.name):
            name = f" {block.name}"
        f.write(
            f"{pad}BLOCK {fmt_addr(block.start) or '?'}..{fmt_addr(block.end)}{name}\n"
        )
        ev = block.exit_event
        target = effective_target(ev)
        if ev.mnem:
            display_mnem = "OPAQUE_CHAIN" if ev.kind == "CALL_RET_TRAMPOLINE" else ev.mnem.upper()
            f.write(f"{pad}  END {fmt_addr(ev.src)}  {display_mnem} {ev.op}")
            if target is not None:
                f.write(f"  target={fmt_addr(target)}")
            f.write("\n")
        if next_block is not None:
            outcome = branch_outcome_for_transition(block, next_block)
            if ev.mnem in COND_MNEMS:
                actual = fmt_addr(next_block.start)
                if outcome == "TAKEN":
                    f.write(f"{pad}  TAKEN -> {actual}\n")
                elif outcome == "NOT_TAKEN":
                    f.write(f"{pad}  NOT TAKEN -> fallthrough {actual}\n")
                elif outcome:
                    f.write(f"{pad}  {outcome} -> observed block {actual}\n")
            elif ev.kind == "CALL_RET_TRAMPOLINE":
                f.write(f"{pad}  OPAQUE_CHAIN -> {fmt_addr(next_block.start)}\n")
            elif ev.mnem == "jmp":
                f.write(f"{pad}  JMP -> {fmt_addr(next_block.start)}\n")
            elif ev.mnem == "ret":
                f.write(f"{pad}  RET -> {fmt_addr(next_block.start)}\n")
        for bridge in block.internal_bridges:
            f.write(
                f"{pad}  [collapsed internal short JCC] {fmt_addr(bridge.src)} "
                f"{bridge.mnem.upper()} {bridge.op} TAKEN\n"
            )

    with path.open("w", encoding="utf-8") as f:
        f.write(
            "CHRONOLOGICAL BLOCK-AWARE CALL TREE\n"
            "CALL creates a child FRAME; RET closes it; JMP/JCC only move between BLOCKs.\n"
            "BLOCK A..B means first reconstructed instruction address A through terminating control instruction B.\n\n"
        )

        def rec(fr: Frame, indent: int = 0):
            pad = "  " * indent
            if fr.frame_id == 0:
                f.write("ROOT\n")
            else:
                f.write(
                    f"{pad}└─ FRAME {fr.frame_id} depth={fr.depth} "
                    f"CALL {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)}"
                )
                if fr.closed_by == "ret":
                    actual_ret = frame_ret_target(fr)
                    f.write(
                        f"  [RET {fmt_addr(fr.ret_src)} -> {fmt_addr(actual_ret)}]"
                    )
                else:
                    f.write(f"  [{fr.closed_by}]")
                f.write("\n")

            items = chronological_frame_items(fr, by_frame, children)
            block_items = [x for x in items if x[2] == "block"]
            shown_blocks = 0
            for pos, (_, _, typ, obj) in enumerate(items):
                if typ == "frame":
                    rec(obj, indent + (0 if fr.frame_id == 0 else 1))
                    continue

                if shown_blocks >= max_blocks_per_frame:
                    remaining = len(block_items) - shown_blocks
                    f.write(f"{pad}  ... {remaining} more blocks in this frame\n")
                    continue
                shown_blocks += 1

                # Find next block in this same frame chronologically. Child frame items do not count.
                next_block = None
                for _, _, typ2, obj2 in items[pos + 1:]:
                    if typ2 == "block":
                        next_block = obj2
                        break
                block_pad = pad + ("  " if fr.frame_id != 0 else "  ")
                emit_block(f, obj, block_pad, next_block)

                # If a CALL terminated this block, the child frame is printed by the
                # timeline item with the same idx immediately after this block.

            if fr.frame_id != 0 and fr.closed_by == "ret":
                actual_ret = frame_ret_target(fr)
                f.write(
                    f"{pad}   RETURN TO FRAME {fr.parent_frame_id}: "
                    f"{fmt_addr(actual_ret)}"
                )
                if fr.return_to_observed is not None and fr.return_to_observed != actual_ret:
                    f.write(f"  [next logged branch {fmt_addr(fr.return_to_observed)}]")
                f.write("\n")

        rec(frames[0])


def collect_graph_blocks(blocks: list[DynamicBlock]):
    """Merge loop repetitions within the same frame into one annotatable node."""
    buckets = {}
    order = []
    for b in blocks:
        nid = stable_block_node_id(b)
        if nid not in buckets:
            buckets[nid] = {"rep": b, "count": 0, "occurrences": []}
            order.append(nid)
        buckets[nid]["count"] += 1
        buckets[nid]["occurrences"].append(b.block_id)
    return buckets, order


def collect_graph_flow_edges(blocks: list[DynamicBlock]):
    """Aggregate chronological block-to-block transitions."""
    ctr = {}
    for a, b in zip(blocks, blocks[1:]):
        src = stable_block_node_id(a)
        dst = stable_block_node_id(b)
        label = flow_edge_label(a, b)
        kind = a.exit_event.kind
        outcome = branch_outcome_for_transition(a, b)
        k = (src, dst, kind, label, outcome)
        if k not in ctr:
            ctr[k] = {"count": 0, "src_block": a, "dst_block": b}
        ctr[k]["count"] += 1
    return ctr


@dataclass(slots=True)
class GraphIndex:
    buckets: dict
    order: list[str]
    flow: dict
    frame_map: dict[int, Frame]


def build_graph_index(blocks: list[DynamicBlock], frames: list[Frame]) -> GraphIndex:
    buckets, order = collect_graph_blocks(blocks)
    return GraphIndex(
        buckets=buckets,
        order=order,
        flow=collect_graph_flow_edges(blocks),
        frame_map={fr.frame_id: fr for fr in frames},
    )


def load_manual_annotations_from_graphml(path: Path) -> dict[str, dict[str, str]]:
    """Streaming preservation of user-edited fields from prior yEd GraphML.

    V10 used ``ET.parse`` and kept the complete previous graph in memory before
    constructing the next one.  ``iterparse`` retains only the current node.
    """
    if not path.exists():
        return {}
    key_names: dict[str, str] = {}
    wanted = {"manual_name", "manual_note", "status", "patch_candidate"}
    out: dict[str, dict[str, str]] = {}
    try:
        for event, el in ET.iterparse(path, events=("end",)):
            if el.tag == qn(GRAPHML_NS, "key"):
                key_id = el.get("id")
                name = el.get("attr.name")
                if key_id and name:
                    key_names[key_id] = name
                el.clear()
                continue
            if el.tag != qn(GRAPHML_NS, "node"):
                continue
            nid = el.get("id")
            if nid:
                values = {}
                for data in el.findall(qn(GRAPHML_NS, "data")):
                    name = key_names.get(data.get("key", ""))
                    if name in wanted and data.text:
                        values[name] = data.text
                if values:
                    out[nid] = values
            el.clear()
    except Exception:
        return {}
    return out

def _add_data(el, key_id: str, value) -> None:
    d = ET.SubElement(el, qn(GRAPHML_NS, "data"), {"key": key_id})
    d.text = "" if value is None else str(value)


def _yed_shape_node(node_el, label: str, shape: str = "roundrectangle") -> None:
    d = ET.SubElement(node_el, qn(GRAPHML_NS, "data"), {"key": "d_graphics_node"})
    sn = ET.SubElement(d, qn(Y_NS, "ShapeNode"))
    ET.SubElement(sn, qn(Y_NS, "Geometry"), {"height": "72.0", "width": "260.0", "x": "0.0", "y": "0.0"})
    ET.SubElement(sn, qn(Y_NS, "Fill"), {"color": "#FFFFFF", "transparent": "false"})
    ET.SubElement(sn, qn(Y_NS, "BorderStyle"), {"color": "#000000", "type": "line", "width": "1.0"})
    nl = ET.SubElement(sn, qn(Y_NS, "NodeLabel"), {"alignment": "left", "fontFamily": "Consolas", "fontSize": "10", "modelName": "internal", "modelPosition": "c", "visible": "true"})
    nl.text = label
    ET.SubElement(sn, qn(Y_NS, "Shape"), {"type": shape})


def _yed_group_graphics(node_el, label: str) -> None:
    d = ET.SubElement(node_el, qn(GRAPHML_NS, "data"), {"key": "d_graphics_node"})
    proxy = ET.SubElement(d, qn(Y_NS, "ProxyAutoBoundsNode"))
    realizers = ET.SubElement(proxy, qn(Y_NS, "Realizers"), {"active": "0"})
    for closed in ("false", "true"):
        gn = ET.SubElement(realizers, qn(Y_NS, "GroupNode"))
        ET.SubElement(gn, qn(Y_NS, "Geometry"), {"height": "120.0", "width": "320.0", "x": "0.0", "y": "0.0"})
        ET.SubElement(gn, qn(Y_NS, "Fill"), {"color": "#F2F2F2", "transparent": "false"})
        ET.SubElement(gn, qn(Y_NS, "BorderStyle"), {"color": "#666666", "type": "line", "width": "1.0"})
        nl = ET.SubElement(gn, qn(Y_NS, "NodeLabel"), {"alignment": "left", "fontFamily": "Consolas", "fontSize": "11", "modelName": "internal", "modelPosition": "t", "visible": "true"})
        nl.text = label
        ET.SubElement(gn, qn(Y_NS, "Shape"), {"type": "roundrectangle"})
        ET.SubElement(gn, qn(Y_NS, "State"), {"closed": closed, "closedHeight": "50.0", "closedWidth": "260.0", "innerGraphDisplayEnabled": "false"})
        ET.SubElement(gn, qn(Y_NS, "Insets"), {"bottom": "15", "bottomF": "15.0", "left": "15", "leftF": "15.0", "right": "15", "rightF": "15.0", "top": "30", "topF": "30.0"})
        ET.SubElement(gn, qn(Y_NS, "BorderInsets"), {"bottom": "0", "bottomF": "0.0", "left": "0", "leftF": "0.0", "right": "0", "rightF": "0.0", "top": "0", "topF": "0.0"})


def _yed_edge_graphics(edge_el, label: str, kind: str) -> None:
    d = ET.SubElement(edge_el, qn(GRAPHML_NS, "data"), {"key": "d_graphics_edge"})
    pe = ET.SubElement(d, qn(Y_NS, "PolyLineEdge"))
    ET.SubElement(pe, qn(Y_NS, "Path"), {"sx": "0.0", "sy": "0.0", "tx": "0.0", "ty": "0.0"})
    ET.SubElement(pe, qn(Y_NS, "LineStyle"), {"color": "#000000", "type": "line", "width": "1.0"})
    ET.SubElement(pe, qn(Y_NS, "Arrows"), {"source": "none", "target": "standard"})
    el = ET.SubElement(pe, qn(Y_NS, "EdgeLabel"), {"fontFamily": "Consolas", "fontSize": "9", "visible": "true"})
    el.text = label
    ET.SubElement(pe, qn(Y_NS, "BendStyle"), {"smoothed": "false"})


def frame_ancestors(frame_id: int, frame_map: dict[int, Frame]) -> list[int]:
    out = []
    cur = frame_id
    while cur >= 0 and cur in frame_map:
        out.append(cur)
        if cur == 0:
            break
        cur = frame_map[cur].parent_frame_id
    return out


def frame_lca(a: int, b: int, frame_map: dict[int, Frame]) -> int:
    """Lowest common ancestor without allocating ancestor lists/sets per edge."""
    if a not in frame_map or b not in frame_map:
        return 0
    da = frame_map[a].depth
    db = frame_map[b].depth
    while da > db and a in frame_map and a != 0:
        a = frame_map[a].parent_frame_id
        da -= 1
    while db > da and b in frame_map and b != 0:
        b = frame_map[b].parent_frame_id
        db -= 1
    while a != b:
        if a not in frame_map or b not in frame_map:
            return 0
        if a == 0 or b == 0:
            return 0
        a = frame_map[a].parent_frame_id
        b = frame_map[b].parent_frame_id
    return a


def write_yed_graphml(path: Path, blocks: list[DynamicBlock], frames: list[Frame], preserved=None, graph_index: GraphIndex | None = None) -> None:
    preserved = preserved or {}
    root = ET.Element(qn(GRAPHML_NS, "graphml"))

    def key(kid, scope, name=None, typ="string", ytype=None):
        attrs = {"id": kid, "for": scope}
        if name is not None:
            attrs["attr.name"] = name
            attrs["attr.type"] = typ
        if ytype is not None:
            attrs["yfiles.type"] = ytype
        ET.SubElement(root, qn(GRAPHML_NS, "key"), attrs)

    key("d_graphics_node", "node", ytype="nodegraphics")
    key("d_graphics_edge", "edge", ytype="edgegraphics")
    for kid, name in [
        ("d_kind", "kind"), ("d_frame", "frame_id"), ("d_parent", "parent_frame_id"),
        ("d_depth", "depth"), ("d_start", "start"), ("d_end", "end"),
        ("d_entry", "entry_mode"), ("d_exit_kind", "exit_kind"), ("d_exit_target", "exit_target"),
        ("d_count", "count"), ("d_occ", "occurrences"), ("d_manual_name", "manual_name"),
        ("d_manual_note", "manual_note"), ("d_status", "status"), ("d_patch", "patch_candidate"),
    ]:
        key(kid, "node", name)
    for kid, name in [
        ("e_kind", "kind"), ("e_count", "count"), ("e_outcome", "outcome"),
        ("e_src_frame", "src_frame"), ("e_dst_frame", "dst_frame"),
    ]:
        key(kid, "edge", name)

    top = ET.SubElement(root, qn(GRAPHML_NS, "graph"), {"id": "G", "edgedefault": "directed"})
    graph_index = graph_index or build_graph_index(blocks, frames)
    frame_map = graph_index.frame_map
    children = defaultdict(list)
    for fr in frames:
        if fr.frame_id != 0:
            children[fr.parent_frame_id].append(fr)
    for xs in children.values():
        xs.sort(key=lambda fr: fr.start_idx)

    buckets, order = graph_index.buckets, graph_index.order
    frame_block_ids = defaultdict(list)
    for nid in order:
        rep = buckets[nid]["rep"]
        frame_block_ids[rep.frame_id].append(nid)

    graph_elements = {0: top}

    def add_frame_group(fr: Frame, parent_graph):
        fid = stable_frame_node_id(fr.frame_id)
        n = ET.SubElement(parent_graph, qn(GRAPHML_NS, "node"), {"id": fid, "yfiles.foldertype": "group"})
        label = (
            f"FRAME {fr.frame_id}  depth={fr.depth}\n"
            f"CALL {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)}\n"
            f"{fr.closed_by}"
        )
        if fr.ret_src:
            label += f"  RET {fmt_addr(fr.ret_src)} -> {fmt_addr(fr.return_to_observed)}"
        _yed_group_graphics(n, label)
        _add_data(n, "d_kind", "FRAME")
        _add_data(n, "d_frame", fr.frame_id)
        _add_data(n, "d_parent", fr.parent_frame_id)
        _add_data(n, "d_depth", fr.depth)
        ann = preserved.get(fid, {})
        for k, keyid in [("manual_name","d_manual_name"),("manual_note","d_manual_note"),("status","d_status"),("patch_candidate","d_patch")]:
            _add_data(n, keyid, ann.get(k, ""))
        g = ET.SubElement(n, qn(GRAPHML_NS, "graph"), {"id": f"{fid}:", "edgedefault": "directed"})
        graph_elements[fr.frame_id] = g
        return g

    def build_frame_nodes(frame_id: int):
        g = graph_elements[frame_id]
        for nid in frame_block_ids.get(frame_id, []):
            item = buckets[nid]
            b = item["rep"]
            n = ET.SubElement(g, qn(GRAPHML_NS, "node"), {"id": nid})
            _yed_shape_node(n, block_short_label(b, item["count"]))
            _add_data(n, "d_kind", "BLOCK")
            _add_data(n, "d_frame", b.frame_id)
            _add_data(n, "d_parent", frame_map[b.frame_id].parent_frame_id if b.frame_id in frame_map else "")
            _add_data(n, "d_depth", b.depth)
            _add_data(n, "d_start", fmt_addr(b.start))
            _add_data(n, "d_end", fmt_addr(b.end))
            _add_data(n, "d_entry", b.entry_mode)
            _add_data(n, "d_exit_kind", b.exit_event.kind)
            _add_data(n, "d_exit_target", fmt_addr(effective_target(b.exit_event)))
            _add_data(n, "d_count", item["count"])
            _add_data(n, "d_occ", ";".join(map(str, item["occurrences"])))
            ann = preserved.get(nid, {})
            for k, keyid in [("manual_name","d_manual_name"),("manual_note","d_manual_note"),("status","d_status"),("patch_candidate","d_patch")]:
                _add_data(n, keyid, ann.get(k, ""))

        for child in children.get(frame_id, []):
            add_frame_group(child, g)
            build_frame_nodes(child.frame_id)

    build_frame_nodes(0)

    # Aggregate flow edges and place each edge in the lowest common ancestor graph.
    flow = graph_index.flow
    edge_no = 0
    for (src, dst, kind, label, outcome), meta in flow.items():
        a = meta["src_block"]
        b = meta["dst_block"]
        lca = frame_lca(a.frame_id, b.frame_id, frame_map)
        g = graph_elements.get(lca, top)
        e = ET.SubElement(g, qn(GRAPHML_NS, "edge"), {"id": f"E{edge_no}", "source": src, "target": dst})
        edge_no += 1
        lbl = label + (f" x{meta['count']}" if meta["count"] > 1 else "")
        _yed_edge_graphics(e, lbl, kind)
        _add_data(e, "e_kind", kind)
        _add_data(e, "e_count", meta["count"])
        _add_data(e, "e_outcome", outcome)
        _add_data(e, "e_src_frame", a.frame_id)
        _add_data(e, "e_dst_frame", b.frame_id)

    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)



def write_cytoscape_flow_graphml(path: Path, blocks: list[DynamicBlock], frames: list[Frame], preserved=None, graph_index: GraphIndex | None = None) -> None:
    """
    FLOW-ONLY GraphML.

    Purpose:
      - show only executed control-flow between reconstructed BLOCK nodes;
      - do NOT create FRAME nodes;
      - do NOT create CALL_FRAME or CONTAINS edges;
      - keep frame/depth as node attributes, so they can still be filtered;
      - aggregate repeated block occurrences and repeated edges;
      - expose simple flow centrality counters as node attributes.

    This is the recommended file for the VS Code GraphML Viewer / Cytoscape
    when the goal is to see real hubs/convergence instead of frame membership fans.
    """
    preserved = preserved or {}
    root = ET.Element(qn(GRAPHML_NS, "graphml"))

    def key(kid, scope, name, typ="string"):
        ET.SubElement(
            root,
            qn(GRAPHML_NS, "key"),
            {"id": kid, "for": scope, "attr.name": name, "attr.type": typ},
        )

    node_keys = [
        ("n_label", "label", "string"),
        ("n_kind", "kind", "string"),
        ("n_frame", "frame_id", "int"),
        ("n_parent", "parent_frame_id", "int"),
        ("n_depth", "depth", "int"),
        ("n_start", "start", "string"),
        ("n_end", "end", "string"),
        ("n_entry", "entry_mode", "string"),
        ("n_exit_kind", "exit_kind", "string"),
        ("n_exit_target", "exit_target", "string"),
        ("n_count", "visit_count", "int"),
        ("n_in_degree", "flow_in_degree", "int"),
        ("n_out_degree", "flow_out_degree", "int"),
        ("n_weighted_in", "flow_weighted_in", "int"),
        ("n_weighted_out", "flow_weighted_out", "int"),
        ("n_flow_score", "flow_score", "int"),
        ("n_manual_name", "manual_name", "string"),
        ("n_manual_note", "manual_note", "string"),
        ("n_status", "status", "string"),
        ("n_patch", "patch_candidate", "string"),
    ]
    edge_keys = [
        ("e_label", "label", "string"),
        ("e_kind", "kind", "string"),
        ("e_count", "count", "int"),
        ("e_outcome", "outcome", "string"),
        ("e_src_frame", "src_frame", "int"),
        ("e_dst_frame", "dst_frame", "int"),
        ("e_cross_frame", "cross_frame", "boolean"),
        ("e_predicate_proof", "predicate_proof", "string"),
        ("e_predicate_constant", "predicate_constant", "string"),
        ("e_observed_profile", "observed_profile", "string"),
    ]
    for kid, name, typ in node_keys:
        key(kid, "node", name, typ)
    for kid, name, typ in edge_keys:
        key(kid, "edge", name, typ)

    g = ET.SubElement(root, qn(GRAPHML_NS, "graph"), {"id": "G", "edgedefault": "directed"})
    graph_index = graph_index or build_graph_index(blocks, frames)
    frame_map = graph_index.frame_map
    buckets, order = graph_index.buckets, graph_index.order
    flow = graph_index.flow

    # Compute topology over UNIQUE flow edges plus weighted traversal counts.
    in_neighbors = defaultdict(set)
    out_neighbors = defaultdict(set)
    weighted_in = Counter()
    weighted_out = Counter()
    for (src, dst, kind, label, outcome), meta in flow.items():
        out_neighbors[src].add(dst)
        in_neighbors[dst].add(src)
        weighted_out[src] += meta["count"]
        weighted_in[dst] += meta["count"]

    for nid in order:
        item = buckets[nid]
        b = item["rep"]
        fr = frame_map.get(b.frame_id)
        n = ET.SubElement(g, qn(GRAPHML_NS, "node"), {"id": nid})
        _add_data(n, "n_label", block_short_label(b, item["count"]).replace("\n", " | "))
        _add_data(n, "n_kind", "BLOCK")
        _add_data(n, "n_frame", b.frame_id)
        _add_data(n, "n_parent", fr.parent_frame_id if fr is not None else -1)
        _add_data(n, "n_depth", b.depth)
        _add_data(n, "n_start", fmt_addr(b.start))
        _add_data(n, "n_end", fmt_addr(b.end))
        _add_data(n, "n_entry", b.entry_mode)
        _add_data(n, "n_exit_kind", b.exit_event.kind)
        _add_data(n, "n_exit_target", fmt_addr(effective_target(b.exit_event)))
        _add_data(n, "n_count", item["count"])
        indeg = len(in_neighbors.get(nid, ()))
        outdeg = len(out_neighbors.get(nid, ()))
        win = weighted_in.get(nid, 0)
        wout = weighted_out.get(nid, 0)
        _add_data(n, "n_in_degree", indeg)
        _add_data(n, "n_out_degree", outdeg)
        _add_data(n, "n_weighted_in", win)
        _add_data(n, "n_weighted_out", wout)
        # Deliberately simple/debuggable score; not a graph-theory claim.
        _add_data(n, "n_flow_score", indeg + outdeg + win + wout)
        ann = preserved.get(nid, {})
        for k, keyid in [
            ("manual_name", "n_manual_name"),
            ("manual_note", "n_manual_note"),
            ("status", "n_status"),
            ("patch_candidate", "n_patch"),
        ]:
            _add_data(n, keyid, ann.get(k, ""))

    eid = 0
    for (src, dst, kind, label, outcome), meta in flow.items():
        a = meta["src_block"]
        b = meta["dst_block"]
        e = ET.SubElement(
            g,
            qn(GRAPHML_NS, "edge"),
            {"id": f"E{eid}", "source": src, "target": dst},
        )
        eid += 1
        display_label = label + (f" x{meta['count']}" if meta["count"] > 1 else "")
        _add_data(e, "e_label", display_label)
        _add_data(e, "e_kind", kind)
        _add_data(e, "e_count", meta["count"])
        _add_data(e, "e_outcome", outcome)
        _add_data(e, "e_src_frame", a.frame_id)
        _add_data(e, "e_dst_frame", b.frame_id)
        _add_data(e, "e_cross_frame", "true" if a.frame_id != b.frame_id else "false")
        pev = a.exit_event
        _add_data(e, "e_predicate_proof", pev.predicate_proof)
        _add_data(e, "e_predicate_constant", "" if pev.predicate_constant is None else ("true" if pev.predicate_constant else "false"))
        _add_data(e, "e_observed_profile", pev.observed_profile)

    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def write_cytoscape_full_graphml(path: Path, blocks: list[DynamicBlock], frames: list[Frame], preserved=None, graph_index: GraphIndex | None = None) -> None:
    """Full flat GraphML with FRAME/CALL_FRAME/CONTAINS, kept as an optional structural view."""
    preserved = preserved or {}
    root = ET.Element(qn(GRAPHML_NS, "graphml"))

    def key(kid, scope, name, typ="string"):
        ET.SubElement(root, qn(GRAPHML_NS, "key"), {"id": kid, "for": scope, "attr.name": name, "attr.type": typ})

    node_keys = [
        ("n_label","label"),("n_kind","kind"),("n_frame","frame_id"),("n_parent","parent_frame_id"),
        ("n_depth","depth"),("n_start","start"),("n_end","end"),("n_callsite","callsite"),
        ("n_target","target"),("n_count","count"),("n_manual_name","manual_name"),
        ("n_manual_note","manual_note"),("n_status","status"),("n_patch","patch_candidate"),
    ]
    edge_keys = [("e_label","label"),("e_kind","kind"),("e_count","count","int"),("e_outcome","outcome")]
    for item in node_keys:
        key(item[0], "node", item[1], item[2] if len(item) > 2 else "string")
    for item in edge_keys:
        key(item[0], "edge", item[1], item[2] if len(item) > 2 else "string")

    g = ET.SubElement(root, qn(GRAPHML_NS, "graph"), {"id":"G", "edgedefault":"directed"})
    graph_index = graph_index or build_graph_index(blocks, frames)
    frame_map = graph_index.frame_map

    # Explicit frame nodes make parent/child CALL relationships easy to filter.
    for fr in frames:
        fid = stable_frame_node_id(fr.frame_id)
        n = ET.SubElement(g, qn(GRAPHML_NS, "node"), {"id":fid})
        label = "ROOT" if fr.frame_id == 0 else f"FRAME {fr.frame_id} CALL {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)}"
        _add_data(n,"n_label",label); _add_data(n,"n_kind","FRAME")
        _add_data(n,"n_frame",fr.frame_id); _add_data(n,"n_parent",fr.parent_frame_id); _add_data(n,"n_depth",fr.depth)
        _add_data(n,"n_callsite",fmt_addr(fr.callsite)); _add_data(n,"n_target",fmt_addr(fr.target))
        ann=preserved.get(fid,{})
        for k,keyid in [("manual_name","n_manual_name"),("manual_note","n_manual_note"),("status","n_status"),("patch_candidate","n_patch")]: _add_data(n,keyid,ann.get(k,""))

    buckets, order = graph_index.buckets, graph_index.order
    for nid in order:
        item=buckets[nid]; b=item["rep"]
        n=ET.SubElement(g, qn(GRAPHML_NS,"node"), {"id":nid})
        _add_data(n,"n_label",block_short_label(b,item["count"]).replace("\n"," | "))
        _add_data(n,"n_kind","BLOCK"); _add_data(n,"n_frame",b.frame_id)
        _add_data(n,"n_parent",frame_map[b.frame_id].parent_frame_id if b.frame_id in frame_map else "")
        _add_data(n,"n_depth",b.depth); _add_data(n,"n_start",fmt_addr(b.start)); _add_data(n,"n_end",fmt_addr(b.end)); _add_data(n,"n_count",item["count"])
        ann=preserved.get(nid,{})
        for k,keyid in [("manual_name","n_manual_name"),("manual_note","n_manual_note"),("status","n_status"),("patch_candidate","n_patch")]: _add_data(n,keyid,ann.get(k,""))

    eid=0
    # Frame hierarchy edges.
    for fr in frames:
        if fr.frame_id==0: continue
        e=ET.SubElement(g, qn(GRAPHML_NS,"edge"), {"id":f"H{eid}","source":stable_frame_node_id(fr.parent_frame_id),"target":stable_frame_node_id(fr.frame_id)})
        eid+=1; _add_data(e,"e_label",f"CALL {fmt_addr(fr.callsite)} -> {fmt_addr(fr.target)}"); _add_data(e,"e_kind","CALL_FRAME"); _add_data(e,"e_count",1); _add_data(e,"e_outcome","")

    # Membership edges let Cytoscape reveal which blocks belong to each frame.
    for nid in order:
        b=buckets[nid]["rep"]
        e=ET.SubElement(g, qn(GRAPHML_NS,"edge"), {"id":f"M{eid}","source":stable_frame_node_id(b.frame_id),"target":nid})
        eid+=1; _add_data(e,"e_label","contains"); _add_data(e,"e_kind","CONTAINS"); _add_data(e,"e_count",1); _add_data(e,"e_outcome","")

    for (src,dst,kind,label,outcome),meta in graph_index.flow.items():
        e=ET.SubElement(g, qn(GRAPHML_NS,"edge"), {"id":f"E{eid}","source":src,"target":dst})
        eid+=1; _add_data(e,"e_label",label); _add_data(e,"e_kind",kind); _add_data(e,"e_count",meta["count"]); _add_data(e,"e_outcome",outcome)

    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)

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
    """Greedy exact fold without repeated list-slice allocation."""
    sigs = [event_sig(ev) for ev in events]
    return [
        FoldedItem(rep, events[start:start + length])
        for rep, start, length in _fold_repeat_ranges(sigs, min_repeats, max_seq_len)
    ]

def edge_key(ev: Event):
    return (ev.src, ev.resolved, ev.mnem, ev.op.lower(), ev.kind)


def write_events_csv(path: Path, events: list[Event]) -> None:
    cols = [
        "idx", "src", "mnem", "op", "kind", "target", "target_reg",
        "resolved", "target_name", "branchdest", "taken", "brtrue", "brfalse", "ret_to", "tid", "rflags", "actual_next_rip",
        "predicate_constant", "predicate_proof", "predicate_reason", "flag_source_ins",
        "observed_profile", "profile_visits", "profile_taken", "profile_not_taken",
        "label", "comment", "dst_label", "dst_comment",
        "depth_before", "depth_after",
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
                "target_name": ev.target_name,
                "branchdest": fmt_addr(ev.branchdest),
                "taken": "" if ev.explicit_taken is None else int(ev.explicit_taken),
                "brtrue": fmt_addr(ev.brtrue),
                "brfalse": fmt_addr(ev.brfalse),
                "ret_to": fmt_addr(ev.ret_to),
                "tid": "" if ev.tid is None else ev.tid,
                "rflags": fmt_addr(ev.rflags),
                "actual_next_rip": fmt_addr(ev.actual_next_rip),
                "predicate_constant": "" if ev.predicate_constant is None else int(ev.predicate_constant),
                "predicate_proof": ev.predicate_proof,
                "predicate_reason": ev.predicate_reason,
                "flag_source_ins": ev.flag_source_ins,
                "observed_profile": ev.observed_profile,
                "profile_visits": ev.profile_visits,
                "profile_taken": ev.profile_taken,
                "profile_not_taken": ev.profile_not_taken,
                "label": ev.label,
                "comment": ev.comment,
                "dst_label": ev.dst_label,
                "dst_comment": ev.dst_comment,
                "depth_before": ev.depth_before,
                "depth_after": ev.depth_after,
                "frame_id_before": ev.frame_id_before,
                "frame_id_after": ev.frame_id_after,
                "callsite_frame_id": ev.callsite_frame_id,
                "raw": ev.raw or (
                    f"TRACE64 idx={ev.idx} tid={ev.tid} rip={fmt_addr(ev.src)} "
                    f"opcode={ev.opcode.hex()} ins=[{ev.ins}] next={fmt_addr(ev.actual_next_rip)}"
                ),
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
    """Aggregate ordinary and collapsed-chain edges in one linear pass."""
    ctr: Counter = Counter()
    first_idx: dict[tuple, int] = {}
    last_idx: dict[tuple, int] = {}
    chain_ctr: Counter = Counter()
    chain_first: dict[tuple, int] = {}
    chain_last: dict[tuple, int] = {}

    for ev in events:
        if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
            ck = ("CALL_RET_OPAQUE_JUMP", ev.src, ev.chain_target)
            chain_ctr[ck] += 1
            chain_first.setdefault(ck, ev.idx)
            chain_last[ck] = ev.idx
        if ev.resolved is None or ev.chain_id is not None:
            continue
        k = edge_key(ev)
        ctr[k] += 1
        first_idx.setdefault(k, ev.idx)
        last_idx[k] = ev.idx

    cols = ["count", "first_idx", "last_idx", "src", "dst", "mnem", "op", "kind"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for k, count in chain_ctr.most_common():
            kind, src, dst = k
            w.writerow({
                "count": count, "first_idx": chain_first[k], "last_idx": chain_last[k],
                "src": fmt_addr(src), "dst": fmt_addr(dst), "mnem": "chain",
                "op": "call-ret->jcc->jmp", "kind": kind,
            })
        for k, count in ctr.most_common():
            src, dst, mnem, op, kind = k
            w.writerow({
                "count": count, "first_idx": first_idx[k], "last_idx": last_idx[k],
                "src": fmt_addr(src), "dst": fmt_addr(dst), "mnem": mnem,
                "op": op, "kind": kind,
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


def format_event(ev: Event, show_observed_next: bool = True) -> str:
    reg = f" ({ev.target_reg})" if ev.target_reg else ""

    # Para a macro call/ret opaca, o destino lógico é o fim da cadeia,
    # não o stub de RET.
    shown_kind = ev.kind
    shown_target = ev.resolved
    if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
        shown_kind = "CALL_RET_OPAQUE_JUMP"
        shown_target = ev.chain_target
        reg = ""

    line = (
        f"#{ev.idx:<5} {fmt_addr(ev.src)} "
        f"{ev.mnem:<5} {ev.op:<18} {shown_kind:<24} -> {fmt_addr(shown_target)}{reg}"
    )
    if ev.predicate_constant is not None:
        line += f"  [ALG_CONST_{'TRUE' if ev.predicate_constant else 'FALSE'}: {ev.predicate_reason}]"
    elif ev.observed_profile:
        line += f"  [{ev.observed_profile} x{ev.profile_visits}]"

    if (
        show_observed_next
        and shown_target is not None
        and ev.next_src is not None
        and ev.mnem != "call"
    ):
        line += (
            f"  [entry={fmt_addr(shown_target)}; "
            f"next_branch=#{ev.next_idx}@{fmt_addr(ev.next_src)}]"
        )

    return line


def format_hidden_gap(prev_idx: int, next_idx: int) -> str:
    hidden = next_idx - prev_idx - 1
    if hidden <= 0:
        return ""
    if hidden == 1:
        return f"[... 1 transferência omitida: #{prev_idx + 1} ...]"
    return (
        f"[... {hidden} transferências omitidas: "
        f"#{prev_idx + 1}..#{next_idx - 1} ...]"
    )


def write_event_calltree(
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

    # Todos os eventos do frame são necessários para calcular lacunas sem
    # contar eventos pertencentes a frames filhos.
    all_frame_events = defaultdict(list)
    for ev in events:
        all_frame_events[ev.frame_id_before].append(ev)

    frame_events = defaultdict(list)
    for ev in events:
        # O calltree mostra transferências estruturais. O fluxo integral fica
        # em .flow.txt.
        if ev.kind in {
            "CALL", "RET",
            "INDIRECT_JMP_RESOLVED", "INDIRECT_JMP_UNRESOLVED",
            "COND_JMP", "CALL_RET_TRAMPOLINE",
        }:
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
                    f.write(
                        f" ret={fmt_addr(fr.ret_src)} "
                        f"next_obs={fmt_addr(fr.return_to_observed)}"
                    )
                f.write("\n")

            evs = frame_events.get(fr.frame_id, [])
            all_evs = all_frame_events.get(fr.frame_id, [])
            all_pos = {ev.idx: i for i, ev in enumerate(all_evs)}
            printed = 0
            last_printed: Event | None = None

            def hidden_between(prev: Event, nxt: Event) -> list[Event]:
                p1 = all_pos.get(prev.idx)
                p2 = all_pos.get(nxt.idx)
                if p1 is None or p2 is None or p2 <= p1 + 1:
                    return []
                hidden = all_evs[p1 + 1:p2]

                # Eventos internos da macro já estão representados pela aresta
                # CALL_RET_OPAQUE_JUMP; não chamá-los de "omitidos".
                if (
                    prev.kind == "CALL_RET_TRAMPOLINE"
                    and prev.chain_id is not None
                    and hidden
                    and all(ev.chain_id == prev.chain_id for ev in hidden)
                ):
                    return []
                return hidden

            def emit_gap(nxt: Event, extra_indent: str = "  "):
                nonlocal last_printed
                if last_printed is None:
                    return
                hidden = hidden_between(last_printed, nxt)
                if not hidden:
                    return
                first_idx = hidden[0].idx
                last_idx = hidden[-1].idx
                if len(hidden) == 1:
                    msg = f"[... 1 transferência do mesmo frame omitida: #{first_idx} ...]"
                else:
                    msg = (
                        f"[... {len(hidden)} transferências do mesmo frame omitidas: "
                        f"#{first_idx}..#{last_idx} ...]"
                    )
                f.write(f"{pad}{extra_indent}{msg}\n")

            if fold_repeats:
                folded = fold_repeated_sequences(
                    evs,
                    min_repeats=min_repeat,
                    max_seq_len=max_seq_len,
                )
                ev_cursor = 0

                for pos, item in enumerate(folded):
                    consumed_count = len(item.seq) * item.repeat
                    if printed >= max_events_per_frame:
                        remaining = sum(
                            len(x.seq) * x.repeat for x in folded[pos:]
                        )
                        f.write(
                            f"{pad}  ... {remaining} more relevant events "
                            f"in this frame\n"
                        )
                        break

                    first = evs[ev_cursor]
                    emit_gap(first)

                    if item.repeat > 1:
                        f.write(
                            f"{pad}  [REPEAT x{item.repeat}] "
                            f"sequence len={len(item.seq)} "
                            f"idx={item.seq[0].idx}..{item.seq[-1].idx}\n"
                        )
                        seq_last: Event | None = None
                        for ev in item.seq:
                            if seq_last is not None:
                                hidden = hidden_between(seq_last, ev)
                                if hidden:
                                    first_idx = hidden[0].idx
                                    last_idx = hidden[-1].idx
                                    if len(hidden) == 1:
                                        msg = (
                                            f"[... 1 transferência do mesmo frame "
                                            f"omitida: #{first_idx} ...]"
                                        )
                                    else:
                                        msg = (
                                            f"[... {len(hidden)} transferências do mesmo "
                                            f"frame omitidas: #{first_idx}..#{last_idx} ...]"
                                        )
                                    f.write(f"{pad}      {msg}\n")
                            f.write(
                                f"{pad}    "
                                f"{format_event(ev, show_observed_next=True)}\n"
                            )
                            seq_last = ev
                        printed += len(item.seq)
                    else:
                        ev = item.seq[0]
                        f.write(
                            f"{pad}  "
                            f"{format_event(ev, show_observed_next=True)}\n"
                        )
                        printed += 1

                    consumed = evs[ev_cursor:ev_cursor + consumed_count]
                    if consumed:
                        last_printed = consumed[-1]
                    ev_cursor += consumed_count
            else:
                for ev in evs[:max_events_per_frame]:
                    emit_gap(ev)
                    f.write(
                        f"{pad}  "
                        f"{format_event(ev, show_observed_next=True)}\n"
                    )
                    last_printed = ev
                if len(evs) > max_events_per_frame:
                    f.write(
                        f"{pad}  ... "
                        f"{len(evs) - max_events_per_frame} "
                        f"more relevant events in this frame\n"
                    )

            for child in children.get(fr.frame_id, []):
                rec(child, indent + 1)

        rec(frames[0])


def write_dynamic_flow(
    path: Path,
    events: list[Event],
    fold_repeats: bool = True,
    min_repeat: int = 3,
    max_seq_len: int = 64,
) -> None:
    """
    Escreve o caminho dinâmico linear completo.

    Diferentemente de calltree.txt, este arquivo não tenta transformar JMP em
    frame. Cada linha é uma aresta real src -> resolved e informa onde apareceu
    a próxima branch no log.
    """
    logical: list[Event] = []
    for ev in events:
        if ev.kind in {
            "OPAQUE_RET_STUB",
            "OPAQUE_JUMP_CHAIN",
            "OPAQUE_JUMP_CHAIN_TARGET",
        }:
            continue
        logical.append(ev)

    with path.open("w", encoding="utf-8") as f:
        f.write(
            "DYNAMIC CONTROL-FLOW PATH\n"
            "src --instruction--> resolved; next_branch é a próxima "
            "transferência observada, não o destino do salto.\n\n"
        )

        if not fold_repeats:
            for ev in logical:
                f.write(
                    f"d{ev.depth_before} f{ev.frame_id_before} "
                    f"{format_event(ev, show_observed_next=True)}\n"
                )
            return

        folded = fold_repeated_sequences(
            logical,
            min_repeats=min_repeat,
            max_seq_len=max_seq_len,
        )
        logical_pos = 0
        for item in folded:
            if item.repeat > 1:
                f.write(
                    f"[REPEAT x{item.repeat}] sequence len={len(item.seq)} "
                    f"coverage={item.repeat * len(item.seq)} "
                    f"first_idx={item.seq[0].idx}\n"
                )
                for ev in item.seq:
                    f.write(
                        f"  d{ev.depth_before} f{ev.frame_id_before} "
                        f"{format_event(ev, show_observed_next=True)}\n"
                    )
                f.write("\n")
                logical_pos += item.repeat * len(item.seq)
            else:
                ev = item.seq[0]
                f.write(
                    f"d{ev.depth_before} f{ev.frame_id_before} "
                    f"{format_event(ev, show_observed_next=True)}\n"
                )
                logical_pos += 1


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
    frame_map = {fr.frame_id: fr for fr in frames}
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

        # Não desenhar "next" como se eventos filtrados fossem adjacentes.
        # Quando há eventos omitidos, a aresta deixa isso explícito.
        for a, b in zip(selected, selected[1:]):
            hidden = max(0, b.idx - a.idx - 1)
            label = "next observed" if hidden == 0 else f"next selected ({hidden} omitted)"
            f.write(
                f'  e{a.idx} -> e{b.idx} '
                f'[style=dotted, color="gray", label="{label}"];\n'
            )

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
    """Write summary without quadratic rescans of indirect events."""
    kind_counts = Counter(ev.kind for ev in events)
    indirect_edge_counts: Counter = Counter()
    chain_edges: Counter = Counter()
    for ev in events:
        if ev.kind.startswith("INDIRECT_JMP") and ev.resolved is not None:
            indirect_edge_counts[(ev.src, ev.resolved, ev.target_reg)] += 1
        if ev.kind == "CALL_RET_TRAMPOLINE" and ev.chain_target is not None:
            chain_edges[(ev.src, ev.chain_target)] += 1

    with path.open("w", encoding="utf-8") as f:
        f.write("version=v11-refactor\n")
        f.write(f"events={len(events)}\n")
        f.write(f"frames={len(frames)}\n\n")

        f.write("kind_counts:\n")
        for k, v in kind_counts.most_common():
            f.write(f"  {k}: {v}\n")

        f.write("\nreal_calls:\n")
        for ev in events:
            if ev.kind == "CALL":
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
        for ev in events:
            if ev.kind == "INDIRECT_JMP_UNRESOLVED":
                f.write(f"  #{ev.idx} {fmt_addr(ev.src)} {ev.ins} regs={ev.regs}\n")

        f.write("\nalgebraic_constant_jccs:\n")
        any_const = False
        for ev in events:
            if ev.predicate_constant is None:
                continue
            any_const = True
            f.write(f"  #{ev.idx} {fmt_addr(ev.src)} {ev.mnem} => {ev.predicate_constant} proof={ev.predicate_proof} reason={ev.predicate_reason} source=[{ev.flag_source_ins}] observed={ev.explicit_taken}\n")
        if not any_const:
            f.write("  (nenhum)\n")

        f.write("\nobserved_invariant_jccs_NOT_PROOF:\n")
        seen_prof = set()
        for ev in events:
            if not ev.observed_profile or ev.observed_profile == "OBSERVED_VARIES":
                continue
            key = (ev.src, ev.mnem)
            if key in seen_prof:
                continue
            seen_prof.add(key)
            f.write(f"  {fmt_addr(ev.src)} {ev.mnem} {ev.observed_profile} visits={ev.profile_visits} taken={ev.profile_taken} not_taken={ev.profile_not_taken}\n")
        if not seen_prof:
            f.write("  (nenhum)\n")

        f.write("\nunique_indirect_edges:\n")
        for (src, dst, target_reg), count in indirect_edge_counts.most_common():
            f.write(f"  {fmt_addr(src)} jmp {target_reg} -> {fmt_addr(dst)} x{count}\n")

        f.write("\nopaque_call_ret_chains:\n")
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


def _self_test() -> None:
    # Opcode prefilter: authoritative decode is still Triton; this test only
    # guarantees that common control encodings are never filtered out.
    yes = [
        "e800000000", "e900000000", "eb00", "7500", "0f8500000000",
        "ffd0", "ffe0", "c3", "66e800000000", "67e300",
    ]
    no = ["4889d8", "31c0", "ff00"]
    for hx in yes:
        assert _looks_like_control_opcode(bytes.fromhex(hx)), hx
    for hx in no:
        assert not _looks_like_control_opcode(bytes.fromhex(hx)), hx

    # Algebraic JCC proof remains local and independent from observed profile.
    ev = Event(idx=1, raw="", src=0x1000, ins="jz 0x2000", regs={})
    ev.mnem = "jz"
    classify_jcc_from_immediate_flag_writer(ev, "xor eax, eax")
    assert ev.predicate_constant is True
    assert ev.predicate_proof == "ALGEBRAIC_PROVEN"

    # New folding algorithm must preserve the greedy longest-coverage result.
    xs = []
    for i, src in enumerate([1, 2, 1, 2, 1, 2, 9]):
        e = Event(idx=i, raw="", src=src, ins="jmp 0", regs={})
        e.mnem = "jmp"; e.op = "0"; e.resolved = 0; e.kind = "DIRECT_JMP"
        xs.append(e)
    folded = fold_repeated_sequences(xs, min_repeats=3, max_seq_len=8)
    assert folded[0].repeat == 3 and len(folded[0].seq) == 2
    assert folded[1].repeat == 1 and folded[1].seq[0].src == 9

    # JCC profile counters annotate without retaining per-site event lists.
    ps = []
    for i, taken in enumerate([True, True, True]):
        e = Event(idx=i, raw="", src=0x3000, ins="jz 0x3010", regs={})
        e.mnem = "jz"; e.explicit_taken = taken
        ps.append(e)
    annotate_jcc_profiles(ps)
    assert all(e.observed_profile == "OBSERVED_ALWAYS_TAKEN" for e in ps)
    assert all(e.profile_visits == 3 and e.profile_taken == 3 for e in ps)

    # Minimal frame reconstruction contract.
    call = Event(idx=0, raw="", src=0x100, ins="call 0x200", regs={})
    call.mnem = "call"; call.op = "0x200"; call.resolved = 0x200; call.kind = "CALL"
    ret = Event(idx=1, raw="", src=0x210, ins="ret", regs={})
    ret.mnem = "ret"; ret.resolved = 0x105; ret.kind = "RET"
    frames = reconstruct_stack([call, ret])
    assert len(frames) == 2 and frames[1].closed_by == "ret"

    print("collapse_jumps_callstack_v11 self-test: PASS")


def main() -> None:
    ap = argparse.ArgumentParser(description="Collapse control-flow/callstack from trace64, HTRACE, RKTRACE or legacy jump logs")
    ap.add_argument("log", nargs="?", help=".trace64/.htrace/.rktrace or legacy jump trace log")
    ap.add_argument("--out-prefix", default="cf", help="prefix, can include directory: out/name")
    ap.add_argument("--hot-threshold", type=int, default=5)
    ap.add_argument("--context-max-events", type=int, default=500)
    ap.add_argument("--context-all", action="store_true", help="include pads/noise in context graph")
    ap.add_argument("--calltree-max-events-per-frame", type=int, default=140)
    ap.add_argument("--no-fold", action="store_true", help="disable repeated-sequence folding in calltree")
    ap.add_argument("--min-repeat", type=int, default=3)
    ap.add_argument("--max-seq-len", type=int, default=12)
    ap.add_argument("--tid", type=int, default=None, help="analyze only this TID (recommended for multi-thread traces)")
    ap.add_argument("--allow-mixed-tids", action="store_true", help="allow legacy global-stack behavior when more than one TID is present")
    ap.add_argument("--progress-every", type=int, default=0, metavar="N", help="show raw-load progress/RSS every N records")
    ap.add_argument("--light", action="store_true", help="skip heavy duplicate/visual exports; keep core CSV/calltree/flow/summary")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument(
        "--block-label", action="append", default=[], metavar="ADDRESS=NAME",
        help="name a reconstructed block, e.g. 0x142D30ECC=big_obf_block",
    )
    ap.add_argument("--calltree-max-blocks-per-frame", type=int, default=240)
    ap.add_argument("--address-hints", type=Path, default=None, help="navigation-only JSON hints; labels are prefixed HINT/ and never treated as proof")
    args = ap.parse_args()

    if args.self_test:
        _self_test()
        return
    if not args.log:
        ap.error("log is required unless --self-test is used")

    total_t0 = time.perf_counter()
    input_path = Path(args.log)
    load_t0 = time.perf_counter()
    if input_path.suffix.lower() in {".trace64", ".htrace", ".rktrace"}:
        suffix = input_path.suffix.lower()
        reader_cls = {".htrace": HTraceReader, ".rktrace": RKTraceReader}.get(suffix, Trace64Reader)
        label = {".htrace": "HTRACE", ".rktrace": "RKTRACE"}.get(suffix, "TRACE64")
        print(f"[{label}] loading every-step control flow from {input_path}")
        events = load_trace64_events(
            input_path, reader_cls,
            tid_filter=args.tid,
            progress_every=max(0, args.progress_every),
        )
        print(f"[{label}] control events={len(events)}; Jcc outcomes/RET/indirect targets use next same-TID RIP")
    else:
        events = []
        with input_path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                ev = parse_event(i, line)
                if ev is None:
                    continue
                if args.tid is not None and ev.tid != args.tid:
                    continue
                events.append(ev)
    load_seconds = time.perf_counter() - load_t0

    tids = sorted({ev.tid for ev in events if ev.tid is not None})
    if len(tids) > 1 and args.tid is None and not args.allow_mixed_tids:
        ap.error(
            "multiple TIDs found; a single global CALL/RET stack would mix threads. "
            f"Use --tid <id>. Observed TIDs: {tids[:16]}" + (" ..." if len(tids) > 16 else "")
        )
    if len(tids) > 1 and args.allow_mixed_tids:
        print("[WARN] mixed-TID mode preserves legacy behavior and is not a per-thread callstack proof")

    model_t0 = time.perf_counter()
    mark_pad_calls(events)
    mark_call_ret_opaque_chains(events)
    annotate_jcc_profiles(events)
    frames = reconstruct_stack(events)
    annotate_observed_successors(events)
    try:
        explicit_block_labels = parse_block_labels(args.block_label)
    except ValueError as exc:
        ap.error(str(exc))
    hint_labels = load_address_hints(args.address_hints)
    merged_labels = dict(hint_labels)
    merged_labels.update(explicit_block_labels)
    block_labels = apply_target_labels(events, merged_labels)
    blocks = build_dynamic_blocks(events, frames, block_labels)
    model_seconds = time.perf_counter() - model_t0

    prefix = ensure_prefix(args.out_prefix)
    output_t0 = time.perf_counter()

    # Core machine-readable/human-readable outputs.
    write_events_csv(prefix.with_suffix(".events.csv"), events)
    write_frames_csv(prefix.with_suffix(".frames.csv"), frames)
    edge_counts = write_unique_edges_csv(prefix.with_suffix(".unique_edges.csv"), events)
    write_blocks_csv(prefix.with_suffix(".blocks.csv"), blocks)
    write_block_calltree_chronological(
        prefix.with_suffix(".calltree.txt"), blocks, frames,
        max_blocks_per_frame=args.calltree_max_blocks_per_frame,
    )
    write_summary(prefix.with_suffix(".summary.txt"), events, frames, edge_counts)
    write_dynamic_flow(
        prefix.with_suffix(".flow.txt"), events,
        fold_repeats=not args.no_fold,
        min_repeat=args.min_repeat,
        max_seq_len=max(args.max_seq_len, 64),
    )

    if not args.light:
        write_event_calltree(
            prefix.with_suffix(".events_calltree.txt"), events, frames,
            max_events_per_frame=args.calltree_max_events_per_frame,
            fold_repeats=not args.no_fold,
            min_repeat=args.min_repeat,
            max_seq_len=args.max_seq_len,
        )
        write_blocks_txt(prefix.with_suffix(".blocks.txt"), blocks)
        write_block_calltree_verbose(
            prefix.with_suffix(".calltree_verbose.txt"), blocks, frames,
            max_blocks_per_frame=args.calltree_max_blocks_per_frame,
            fold_repeats=not args.no_fold,
            min_repeat=args.min_repeat,
            max_seq_len=max(args.max_seq_len, 64),
        )

        # Reuse graph aggregation across all three GraphML exporters.
        graph_index = build_graph_index(blocks, frames)
        yed_path = prefix.with_suffix(".yed.graphml")
        preserved_annotations = load_manual_annotations_from_graphml(yed_path)
        write_yed_graphml(yed_path, blocks, frames, preserved_annotations, graph_index)
        write_cytoscape_flow_graphml(
            prefix.with_suffix(".cytoscape.graphml"), blocks, frames,
            preserved_annotations, graph_index,
        )
        write_cytoscape_full_graphml(
            prefix.with_suffix(".cytoscape_full.graphml"), blocks, frames,
            preserved_annotations, graph_index,
        )
        write_flat_dot(prefix.with_suffix(".flat.dot"), edge_counts, args.hot_threshold, important_only=False)
        write_flat_dot(prefix.with_suffix(".important.dot"), edge_counts, args.hot_threshold, important_only=True)
        write_context_dot(
            prefix.with_suffix(".context.dot"), events, frames,
            max_events=args.context_max_events,
            important_only=not args.context_all,
        )

    output_seconds = time.perf_counter() - output_t0
    total_seconds = time.perf_counter() - total_t0
    print(
        f"[V11] events={len(events)} frames={len(frames)} blocks={len(blocks)} "
        f"load={load_seconds:.2f}s model={model_seconds:.2f}s output={output_seconds:.2f}s "
        f"total={total_seconds:.2f}s rss_kb={_rss_kb()} light={args.light}"
    )
    print(f"wrote {prefix.with_suffix('.events.csv')}")
    print(f"wrote {prefix.with_suffix('.frames.csv')}")
    print(f"wrote {prefix.with_suffix('.unique_edges.csv')}")
    print(f"wrote {prefix.with_suffix('.blocks.csv')}")
    print(f"wrote {prefix.with_suffix('.calltree.txt')}")
    print(f"wrote {prefix.with_suffix('.summary.txt')}")
    print(f"wrote {prefix.with_suffix('.flow.txt')}")
    if not args.light:
        print(f"wrote {prefix.with_suffix('.yed.graphml')}")
        print(f"wrote {prefix.with_suffix('.cytoscape.graphml')}  [FLOW ONLY]")
        print(f"wrote {prefix.with_suffix('.cytoscape_full.graphml')}  [FRAME/CONTAINS]")


if __name__ == "__main__":
    main()
