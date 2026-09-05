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
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

MASK64 = (1 << 64) - 1

REG_BASES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

class RegisterAlias(NamedTuple):
    parent: str
    width: int
    bit_offset: int = 0
    zero_extends_parent: bool = False


def _alias(parent: str, width: int, bit_offset: int = 0,
           zero_extends_parent: bool = False) -> RegisterAlias:
    return RegisterAlias(parent, width, bit_offset, zero_extends_parent)


REG_ALIASES: dict[str, RegisterAlias] = {
    "rax": _alias("rax", 64), "eax": _alias("rax", 32, zero_extends_parent=True),
    "ax": _alias("rax", 16), "al": _alias("rax", 8), "ah": _alias("rax", 8, 8),
    "rbx": _alias("rbx", 64), "ebx": _alias("rbx", 32, zero_extends_parent=True),
    "bx": _alias("rbx", 16), "bl": _alias("rbx", 8), "bh": _alias("rbx", 8, 8),
    "rcx": _alias("rcx", 64), "ecx": _alias("rcx", 32, zero_extends_parent=True),
    "cx": _alias("rcx", 16), "cl": _alias("rcx", 8), "ch": _alias("rcx", 8, 8),
    "rdx": _alias("rdx", 64), "edx": _alias("rdx", 32, zero_extends_parent=True),
    "dx": _alias("rdx", 16), "dl": _alias("rdx", 8), "dh": _alias("rdx", 8, 8),
    "rsi": _alias("rsi", 64), "esi": _alias("rsi", 32, zero_extends_parent=True),
    "si": _alias("rsi", 16), "sil": _alias("rsi", 8),
    "rdi": _alias("rdi", 64), "edi": _alias("rdi", 32, zero_extends_parent=True),
    "di": _alias("rdi", 16), "dil": _alias("rdi", 8),
    "rbp": _alias("rbp", 64), "ebp": _alias("rbp", 32, zero_extends_parent=True),
    "bp": _alias("rbp", 16), "bpl": _alias("rbp", 8),
    "rsp": _alias("rsp", 64), "esp": _alias("rsp", 32, zero_extends_parent=True),
    "sp": _alias("rsp", 16), "spl": _alias("rsp", 8),
}
for i in range(8, 16):
    REG_ALIASES[f"r{i}"] = _alias(f"r{i}", 64)
    REG_ALIASES[f"r{i}d"] = _alias(f"r{i}", 32, zero_extends_parent=True)
    REG_ALIASES[f"r{i}w"] = _alias(f"r{i}", 16)
    REG_ALIASES[f"r{i}b"] = _alias(f"r{i}", 8)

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


def norm_reg(op: str) -> Optional[RegisterAlias]:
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


def audit_address_operand(operand: str, step: Step) -> dict:
    """Parse an addressing form for diagnostics without changing the DAG."""
    raw = operand.strip()
    segment = ""
    seg_match = re.search(r"\b(ss|ds|cs|es|fs|gs):", raw, re.I)
    if seg_match:
        segment = seg_match.group(1).lower()
    op = clean_op(raw)
    if not (op.startswith("[") and op.endswith("]")):
        return {"addressing_form": "UNPARSED", "segment": segment, "observed_ea_available": False}
    inside = op[1:-1]
    terms = [term for term in inside.replace("-", "+-").split("+") if term]
    base = index = None
    scale = 1
    displacement = 0
    modeled_ea = 0
    base_value = None
    index_value = None
    unknown = False
    components = []
    for term in terms:
        sign = 1
        token = term
        if token.startswith("-"):
            sign = -1
            token = token[1:]
        if "*" in token:
            reg_name, scale_text = token.split("*", 1)
            alias = norm_reg(reg_name)
            parsed_scale = parse_int(scale_text)
            if alias is None or parsed_scale not in {1, 2, 4, 8} or index is not None:
                unknown = True
                continue
            index = alias.parent
            scale = parsed_scale
            reg_value = step.regs.get(alias.parent)
            index_value = None if reg_value is None else ((reg_value >> alias.bit_offset) & ((1 << alias.width) - 1))
            if reg_value is None:
                unknown = True
            else:
                modeled_ea = (modeled_ea + sign * ((reg_value >> alias.bit_offset) & ((1 << alias.width) - 1)) * scale) & MASK64
            components.append({"kind": "index", "reg": reg_name, "scale": scale, "sign": sign})
            continue
        alias = norm_reg(token)
        if alias is not None:
            if base is None:
                base = alias.parent
                base_value = step.regs.get(alias.parent)
            elif index is None:
                index = alias.parent
                index_value = step.regs.get(alias.parent)
            else:
                unknown = True
            reg_value = step.regs.get(alias.parent)
            if reg_value is None:
                unknown = True
            else:
                modeled_ea = (modeled_ea + sign * ((reg_value >> alias.bit_offset) & ((1 << alias.width) - 1))) & MASK64
            components.append({"kind": "base" if base == alias.parent and len([x for x in components if x["kind"] == "base"]) == 0 else "index", "reg": token, "scale": 1, "sign": sign})
            continue
        immediate = parse_int(token)
        if immediate is None:
            unknown = True
        else:
            displacement += sign * immediate
            modeled_ea = (modeled_ea + sign * immediate) & MASK64
            components.append({"kind": "displacement", "value": sign * immediate})
    if base is None and index is None:
        form = "[absolute]"
    elif index is None and displacement:
        form = "[base+disp]"
    elif index is None:
        form = "[base]"
    elif displacement:
        form = "[base+index*scale+disp]"
    else:
        form = "[base+index*scale]"
    return {
        "addressing_form": form if not unknown else "UNKNOWN",
        "base": base,
        "base_value": base_value,
        "index": index,
        "index_value": index_value,
        "scale": scale,
        "displacement": displacement,
        "segment": segment,
        "modeled_ea": None if unknown else modeled_ea,
        "observed_ea": None,
        "delta": None,
        "observed_ea_available": False,
        "components": components,
        "source_operand": raw,
        "rsp_modeled": step.regs.get("rsp"),
    }


def parse_fields(line: str) -> dict[str, str]:
    fields = {}
    for m in FIELD_RE.finditer(line):
        val = m.group("val")
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[m.group("key")] = val
    return fields


def normalize_instruction_key(ins: str) -> str:
    value = ins.strip().lower()
    value = re.sub(r"\b(?:ss|ds|cs|es|fs|gs):", "", value)
    value = re.sub(r"\s+", "", value)
    value = value.replace("*1", "")
    for alias, canonical in (("cmovnz", "cmovne"), ("cmovz", "cmove"),
                             ("setnz", "setne"), ("setz", "sete"),
                             ("jnz", "jne"), ("jz", "je")):
        value = value.replace(alias, canonical, 1)
    return value


def evaluate_cc_from_rflags(cc: str, rflags: int) -> bool:
    """Evaluate an x86 condition from the flags of one observed step."""
    flags = {
        "cf": (rflags >> 0) & 1, "pf": (rflags >> 2) & 1,
        "zf": (rflags >> 6) & 1, "sf": (rflags >> 7) & 1,
        "of": (rflags >> 11) & 1,
    }
    cc = {"e": "z", "ne": "nz", "a": "nbe", "ae": "nb",
          "b": "c", "be": "na", "g": "nle", "ge": "nl",
          "l": "nge", "le": "ng", "s": "s", "ns": "ns",
          "o": "o", "no": "no", "p": "pe", "np": "po"}.get(cc, cc)
    return {
        "z": flags["zf"] == 1, "nz": flags["zf"] == 0,
        "c": flags["cf"] == 1, "nc": flags["cf"] == 0,
        "na": flags["cf"] == 1 or flags["zf"] == 1,
        "nbe": flags["cf"] == 0 and flags["zf"] == 0,
        "pe": flags["pf"] == 1, "po": flags["pf"] == 0,
        "s": flags["sf"] == 1, "ns": flags["sf"] == 0,
        "o": flags["of"] == 1, "no": flags["of"] == 0,
        "nl": flags["sf"] == flags["of"],
        "nge": flags["sf"] != flags["of"],
        "ng": flags["zf"] == 1 or flags["sf"] != flags["of"],
        "nle": flags["zf"] == 0 and flags["sf"] == flags["of"],
    }[cc]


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
    metadata: dict = field(default_factory=dict)


class Constness:
    CONSTANT = "CONSTANT"
    INPUT_DEPENDENT = "INPUT_DEPENDENT"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ConstProof:
    status: str
    value: Optional[int]
    root: int
    scope: str
    constant_closed: bool
    constants: list[int]
    inputs: list[int]
    unknowns: list[int]
    blockers: list["ConstnessBlocker"]
    observed_change_causes: dict
    input_histogram: dict
    addressing_audit: dict
    expression: str
    reason: str
    input_sensitivity: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        histogram: dict[str, int] = defaultdict(int)
        for blocker in self.blockers:
            histogram[blocker.kind] += 1
        return {
            "status": self.status,
            "value": self.value,
            "value_hex": None if self.value is None else fmt(self.value),
            "root": self.root,
            "scope": self.scope,
            "constant_closed": self.constant_closed,
            "constants": self.constants,
            "inputs": self.inputs,
            "unknowns": self.unknowns,
            "blockers": [blocker.as_dict() for blocker in self.blockers],
            "blocker_histogram": dict(sorted(histogram.items())),
            "observed_change_causes": self.observed_change_causes,
            "input_histogram": self.input_histogram,
            "addressing_audit": self.addressing_audit,
            "expression": self.expression,
            "reason": self.reason,
            "input_sensitivity": self.input_sensitivity,
        }


@dataclass(frozen=True)
class ConstnessBlocker:
    node: int
    kind: str
    rip: Optional[int]
    idx: int
    instruction: str
    value: Optional[int]
    first_consumer: Optional[int]
    consumer_count: int
    previous_idx: Optional[int] = None
    previous_rip: Optional[int] = None
    previous_instruction: str = ""
    expected_value: Optional[int] = None
    observed_value: Optional[int] = None
    address: Optional[int] = None
    rsp_offset: Optional[int] = None
    reaching_def_available: bool = False
    writer_idx: Optional[int] = None
    writer_rip: Optional[int] = None
    cause_class: str = "UNKNOWN"
    xor_delta: Optional[int] = None
    sub_delta: Optional[int] = None
    register: str = ""
    parsed_address_expr: str = ""
    address_audit: dict = field(default_factory=dict)
    reason: str = ""

    def as_dict(self) -> dict:
        return {
            "node": self.node,
            "kind": self.kind,
            "rip": self.rip,
            "idx": self.idx,
            "instruction": self.instruction,
            "value": self.value,
            "first_consumer": self.first_consumer,
            "consumer_count": self.consumer_count,
            "previous_idx": self.previous_idx,
            "previous_rip": self.previous_rip,
            "previous_instruction": self.previous_instruction,
            "expected_value": self.expected_value,
            "observed_value": self.observed_value,
            "address": self.address,
            "rsp_offset": self.rsp_offset,
            "reaching_def_available": self.reaching_def_available,
            "writer_idx": self.writer_idx,
            "writer_rip": self.writer_rip,
            "cause_class": self.cause_class,
            "xor_delta": self.xor_delta,
            "sub_delta": self.sub_delta,
            "register": self.register,
            "parsed_address_expr": self.parsed_address_expr,
            "address_audit": self.address_audit,
            "reason": self.reason,
        }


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
    def __init__(self, image_base: Optional[int] = None, image_size: Optional[int] = None):
        self.nodes: list[Node] = []
        self.reg_origin: dict[str, int] = {}
        self.reg_value: dict[str, int] = {}
        self.mem_origin: dict[int, int] = {}
        self.mem_value: dict[int, int] = {}
        self.writes: list[WriteEvent] = []
        self.warnings: list[str] = []
        self.previous_step: Optional[Step] = None
        self._occurrence_counts: dict[tuple[int, str], int] = defaultdict(int)
        self.previous_occurrence: Optional[int] = None
        self.trace64_audit_index: dict[tuple[int, str], list[dict]] = {}
        self.trace_register_audit: dict[str, list[dict]] = defaultdict(list)
        self.trace64_current_record: Optional[dict] = None
        self.trace_memory_value_nodes: dict[tuple[int, int], int] = {}
        self.image_base = image_base
        self.image_size = image_size

    def new_node(self, kind: str, text: str, step: Optional[Step], value: Optional[int], deps: list[int] | None = None, metadata: Optional[dict] = None) -> int:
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
            metadata=dict(metadata or {}),
        ))
        return nid

    def const(self, value: int, step: Optional[Step]) -> int:
        return self.new_node("CONST", f"const {fmt(value)}", step, value, [])

    def note_step(self, step: Step, model_before: Optional[dict[str, int]] = None,
                  origin_before: Optional[dict[str, int]] = None):
        key = (step.rip, normalize_instruction_key(step.ins))
        occurrence = self._occurrence_counts[key]
        if model_before is not None and self.trace64_audit_index:
            records = self.trace64_audit_index.get(key, [])
            if occurrence < len(records):
                record = records[occurrence]
                trace_before = record.get("regs", {})
                trace_after = record.get("post_regs") or {}
                for reg in ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
                    if reg not in trace_before or reg not in trace_after:
                        continue
                    model_before_value = model_before.get(reg)
                    model_after_value = self.reg_value.get(reg)
                    self.trace_register_audit[reg].append({
                        "occurrence": occurrence,
                        "idx": step.idx,
                        "rip": step.rip,
                        "instruction": step.ins,
                        "model_before": model_before_value,
                        "trace_before": trace_before[reg],
                        "model_after": model_after_value,
                        "trace_after": trace_after[reg],
                        "before_match": model_before_value == trace_before[reg],
                        "after_match": model_after_value == trace_after[reg],
                        "origin_before": None if origin_before is None else origin_before.get(reg),
                        "origin_after": self.reg_origin.get(reg),
                    })
        self.previous_occurrence = self._occurrence_counts[key]
        self._occurrence_counts[key] += 1
        self.previous_step = step

    def trace64_record_for(self, step: Step) -> Optional[dict]:
        key = (step.rip, normalize_instruction_key(step.ins))
        occurrence = self._occurrence_counts[key]
        records = self.trace64_audit_index.get(key, [])
        return records[occurrence] if occurrence < len(records) else None

    def trace_flag_node(self, flag: str, value: int, step: Step) -> int:
        return self.new_node(
            "TRACE_FLAG",
            f"{flag.upper()} = {value} (Trace64)",
            step,
            value,
            [],
            {
                "flag": flag.upper(), "value": value,
                "predicate_source": "TRACE64",
                "predicate_proof": "TRACE_ONLY",
                "scope": "OBSERVED_PATH",
            },
        )

    def trace_memory_access(self, addr: int, step: Step) -> Optional[dict]:
        record = self.trace64_current_record
        if record is None:
            return None
        model_rsp = step.regs.get("rsp")
        trace_rsp = record.get("regs", {}).get("rsp")
        if model_rsp is None or trace_rsp is None:
            return None
        model_rel = (addr - model_rsp) & MASK64
        accesses = record.get("accesses", [])
        provenances = record.get("memory_provenance", [])
        for offset, access in enumerate(accesses):
            observed = access.get("address")
            if observed is None:
                continue
            if observed == addr or ((observed - trace_rsp) & MASK64) == model_rel:
                provenance = provenances[offset] if offset < len(provenances) else {
                    "status": "LIVE_ON_ENTRY", "writers": []
                }
                return {"access": access, "provenance": provenance}
        return None

    def audit_register_divergence(self, reg: str, consumer_rip: int,
                                  consumer_occurrence: Optional[int] = None) -> dict:
        samples = self.trace_register_audit.get(reg, [])
        matched_seen = False
        first = None
        for sample in samples:
            if sample["after_match"]:
                matched_seen = True
            elif matched_seen:
                first = sample
                break
        if first is None and any(not sample["after_match"] for sample in samples):
            first = next(sample for sample in samples if not sample["after_match"])
            status = "INITIAL_STATE_MISMATCH"
        else:
            status = "FIRST_DIVERGENCE_FOUND"
        if first is None:
            return {"register": reg, "consumer_rip": consumer_rip, "status": "NO_DIVERGENCE_FOUND"}
        previous = None
        for sample in samples:
            if sample is first:
                break
            if sample["after_match"]:
                previous = sample
        model_before = first["model_before"]
        trace_before = first["trace_before"]
        model_after = first["model_after"]
        trace_after = first["trace_after"]
        source_audit = []
        match_key = (first["idx"], first["rip"])
        for operand in split_operands(first["instruction"].split(None, 1)[1] if " " in first["instruction"] else ""):
            alias = norm_reg(operand)
            if alias is None:
                continue
            source_sample = next((sample for sample in self.trace_register_audit.get(alias.parent, [])
                                  if (sample["idx"], sample["rip"]) == match_key), None)
            if source_sample is not None:
                source_node = self.nodes[source_sample["origin_before"]] if source_sample["origin_before"] is not None and source_sample["origin_before"] < len(self.nodes) else None
                source_audit.append({
                    "register": alias.parent,
                    "model_before": source_sample["model_before"],
                    "trace_before": source_sample["trace_before"],
                    "match": source_sample["before_match"],
                    "origin": source_sample["origin_before"],
                    "origin_kind": None if source_node is None else source_node.kind,
                    "origin_text": None if source_node is None else source_node.text,
                })
        root_cause = None
        rsp_sample = next((sample for sample in self.trace_register_audit.get("rsp", [])
                           if (sample["idx"], sample["rip"]) == match_key), None)
        relative_comparison = {
            "absolute_match": model_after == trace_after,
            "relative_match": False,
            "classification": "UNCOMPARABLE",
        }
        if rsp_sample is not None and None not in (
                model_after, trace_after,
                rsp_sample.get("model_after"), rsp_sample.get("trace_after")):
            model_delta = (model_after - rsp_sample["model_after"]) & MASK64
            trace_delta = (trace_after - rsp_sample["trace_after"]) & MASK64
            relative_comparison.update({
                "model_rsp_delta": model_delta,
                "trace_rsp_delta": trace_delta,
                "relative_match": model_delta == trace_delta,
                "classification": (
                    "EXACT_MATCH" if model_after == trace_after
                    else "STACK_RELATIVE_EQUIVALENT" if model_delta == trace_delta
                    else "REAL_VALUE_MISMATCH"
                ),
            })
        if rsp_sample is not None:
            for source in source_audit:
                match = re.search(r"rsp\+0x([0-9a-fA-F]+)", source.get("origin_text") or "")
                if match and source.get("model_before") is not None and source.get("trace_before") is not None:
                    displacement = int(match.group(1), 16)
                    model_expected = (rsp_sample["model_before"] + displacement) & MASK64
                    trace_expected = (rsp_sample["trace_before"] + displacement) & MASK64
                    if source["model_before"] == model_expected and source["trace_before"] == trace_expected:
                        root_cause = "STACK_CONTEXT_EQUIVALENT"
        def node_detail(nid):
            if nid is None or nid < 0 or nid >= len(self.nodes):
                return None
            node = self.nodes[nid]
            return {"node": nid, "kind": node.kind, "text": node.text,
                    "rip": node.rip, "idx": node.idx}
        return {
            "register": reg,
            "consumer_rip": consumer_rip,
            "status": status,
            "first_divergence": first,
            "last_matching_step": previous,
            "source_registers": source_audit,
            "root_cause": root_cause,
            "comparison": relative_comparison,
            "origin_before_detail": node_detail(first.get("origin_before")),
            "origin_after_detail": node_detail(first.get("origin_after")),
            "delta": {
                "xor_before": None if model_before is None else model_before ^ trace_before,
                "sub_before": None if model_before is None else model_before - trace_before,
                "xor_after": None if model_after is None else model_after ^ trace_after,
                "sub_after": None if model_after is None else model_after - trace_after,
            },
        }

    def sync_observed_state(self, step: Step):
        for r, v in step.regs.items():
            if r not in self.reg_origin:
                nid = self.new_node("INPUT_REG", f"{r} input at #{step.idx}", step, v, [], {"register": r})
                self.reg_origin[r] = nid
                self.reg_value[r] = v
            elif self.reg_value.get(r) != v:
                old = self.reg_value.get(r)
                previous = self.previous_step
                previous_address_audit = {}
                if previous is not None:
                    previous_ops = split_operands(re.match(r"[a-zA-Z][a-zA-Z0-9]*\s*(.*)$", previous.ins).group(1)) if re.match(r"[a-zA-Z][a-zA-Z0-9]*\s*(.*)$", previous.ins) else []
                    for previous_operand in previous_ops:
                        if "[" in previous_operand and "]" in previous_operand:
                            previous_address_audit = audit_address_operand(previous_operand, previous)
                            previous_address_audit.update({
                                "instruction": previous.ins,
                                "rip": previous.rip,
                                "idx": previous.idx,
                                "occurrence": self.previous_occurrence,
                            })
                            previous_key = (previous.rip, normalize_instruction_key(previous.ins))
                            previous_records = self.trace64_audit_index.get(previous_key, [])
                            if self.previous_occurrence is not None and self.previous_occurrence < len(previous_records):
                                previous_record = previous_records[self.previous_occurrence]
                                previous_address_audit["memory_provenance"] = previous_record.get("memory_provenance", [])
                            break
                nid = self.new_node(
                    "OBSERVED_REG_CHANGE",
                    f"{r} observed {fmt(old)} -> {fmt(v)} before #{step.idx}",
                    step,
                    v,
                    [],
                    {
                        "register": r,
                        "expected_value": old,
                        "observed_value": v,
                        "previous_idx": None if previous is None else previous.idx,
                        "previous_rip": None if previous is None else previous.rip,
                        "previous_instruction": "" if previous is None else previous.ins,
                        "reason": "model lost register provenance",
                        "address_audit": previous_address_audit,
                    },
                )
                self.reg_origin[r] = nid
                self.reg_value[r] = v

        rsp = step.regs.get("rsp")
        if rsp is not None:
            for off, v in step.slots.items():
                addr = (rsp + off) & MASK64
                if addr not in self.mem_origin:
                    nid = self.new_node("INPUT_SLOT", f"[rsp+0x{off:X}] input at #{step.idx} addr={fmt(addr)}", step, v, [], {"slot": f"[rsp+0x{off:X}]", "rsp_offset": off, "address": addr})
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
                        {
                            "address": addr,
                            "rsp_offset": off,
                            "expected_value": old,
                            "observed_value": v,
                            "reason": "model lost memory provenance",
                        },
                    )
                    self.mem_origin[addr] = nid
                    self.mem_value[addr] = v

    def read_reg(self, reg: str, step: Step) -> tuple[Optional[int], int]:
        nr = norm_reg(reg)
        if nr is None:
            nid = self.new_node("UNKNOWN_REG", f"unknown reg {reg}", step, None, [], {"register": reg, "reason": "unsupported register operand"})
            return None, nid
        base, width, bit_offset, _ = nr
        value = self.reg_value.get(base)
        origin = self.reg_origin.get(base)
        if origin is None:
            origin = self.new_node("INPUT_REG", f"{base} implicit input at #{step.idx}", step, value, [], {"register": base})
            self.reg_origin[base] = origin
        if value is not None:
            value = (value >> bit_offset) & ((1 << width) - 1)
        return value, origin

    def write_reg(self, reg: str, value: Optional[int], node: int, step: Step):
        nr = norm_reg(reg)
        if nr is None:
            self.warnings.append(f"#{step.idx} {fmt(step.rip)} cannot write unknown reg {reg}")
            return
        base, width, bit_offset, zero_extends_parent = nr
        old_value = self.reg_value.get(base, 0)
        old_origin = self.reg_origin.get(base)
        source_value = None if value is None else value & ((1 << width) - 1)
        if zero_extends_parent or width == 64:
            new_value = source_value if source_value is None else source_value & MASK64
            write_node = node
        else:
            field_mask = ((1 << width) - 1) << bit_offset
            new_value = None if source_value is None else (
                (old_value & ~field_mask) | ((source_value << bit_offset) & field_mask)
            ) & MASK64
            deps = [dep for dep in (old_origin, node) if dep is not None]
            write_node = self.new_node(
                "PARTIAL_WRITE",
                f"{base}[{bit_offset + width - 1}:{bit_offset}] <- {fmt(source_value)}",
                step,
                new_value,
                deps,
                {"parent": base, "bit_offset": bit_offset, "width": width},
            )
        self.reg_origin[base] = write_node
        if new_value is not None:
            self.reg_value[base] = new_value
        self.writes.append(WriteEvent(step.idx, step.rip, step.ins, base, new_value, write_node, self.nodes[write_node].deps))

    def read_mem(self, addr: Optional[int], step: Step, label: str) -> tuple[Optional[int], int]:
        if addr is None:
            nid = self.new_node("UNKNOWN_MEM_READ", f"read {label} unknown addr", step, None, [], {"label": label, "reason": "memory address unavailable"})
            return None, nid
        value = self.mem_value.get(addr)
        origin = self.mem_origin.get(addr)
        if origin is None:
            traced = self.trace_memory_access(addr, step)
            access = None if traced is None else traced.get("access", {})
            observed = None if access is None else access.get("old")
            if observed is not None:
                if (self.image_base is not None and self.image_size is not None
                        and self.image_base <= addr < self.image_base + self.image_size):
                    nid = self.const(observed, step)
                    self.nodes[nid].metadata.update({
                        "source": "TRACE64_IMAGE_READ",
                        "address": addr,
                        "proof": "STATIC_PROVEN",
                    })
                    self.mem_origin[addr] = nid
                    self.mem_value[addr] = observed
                    return observed, nid
                rsp = step.regs.get("rsp")
                if rsp is not None:
                    offset = (addr - rsp) & MASK64
                    if offset < 0x2000:
                        nid = self.new_node(
                            "INPUT_SLOT", f"[rsp+0x{offset:X}] trace entry input addr={fmt(addr)}",
                            step, observed, [], {
                                "slot": f"[rsp+0x{offset:X}]",
                                "rsp_offset": offset,
                                "address": addr,
                                "source": "TRACE64_ENTRY_STACK",
                                "proof": "TRACE_ONLY",
                            },
                        )
                        self.mem_origin[addr] = nid
                        self.mem_value[addr] = observed
                        return observed, nid
            nid = self.new_node(
                "EXTERNAL_MEM_READ",
                f"external mem {label} addr={fmt(addr)}",
                step,
                value,
                [],
                {"label": label, "address": addr, "reason": "no provenance writer in current model"},
            )
            self.mem_origin[addr] = nid
            origin = nid
        return value, origin

    def write_mem(self, addr: Optional[int], value: Optional[int], node: int, step: Step, label: str):
        if addr is None:
            self.warnings.append(f"#{step.idx} {fmt(step.rip)} cannot write unknown mem {label}")
            return
        self.mem_origin[addr] = node
        traced = self.trace_memory_access(addr, step)
        if traced and traced["access"].get("kind") in {"write", "readwrite"}:
            observed = traced["access"].get("address")
            size = traced["access"].get("size") or 1
            if observed is not None:
                for offset in range(size):
                    self.trace_memory_value_nodes[(self.trace64_current_record.get("tid", 0), observed + offset)] = node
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
                bridge = self.trace_memory_access(addr, step) if addr is not None else None
                value_node = None
                if bridge and bridge["provenance"].get("status") == "UNIQUE_REACHING_DEF":
                    observed = bridge["access"].get("address")
                    size = bridge["access"].get("size") or 1
                    tids = self.trace64_current_record.get("tid", 0) if self.trace64_current_record else 0
                    node_ids = {self.trace_memory_value_nodes.get((tids, observed + offset))
                                for offset in range(size)} if observed is not None else set()
                    node_ids.discard(None)
                    if len(node_ids) == 1:
                        value_node = next(iter(node_ids))
                    elif bridge["provenance"].get("writers"):
                        writer_rips = {writer[1] for writer in bridge["provenance"]["writers"]}
                        writer_nodes = [node for node in reversed(self.nodes)
                                        if node.kind == "MEM_WRITE" and node.rip in writer_rips and node.deps]
                        if writer_nodes:
                            value_node = writer_nodes[0].deps[0]
                if value_node is not None:
                    n = self.new_node(
                        "MEM_READ", f"read {op} addr={fmt(addr)}", step, v,
                        [value_node, addr_node],
                        {
                            "memory_provenance": "UNIQUE_REACHING_DEF",
                            "value_node": value_node,
                            "scope": "OBSERVED_PATH",
                        },
                    )
                else:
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
                    if addr is not None and not deps:
                        deps = [self.const(addr, step)]
                    metadata = {
                        "parsed_address_expr": expr,
                        "address": addr,
                        "reason": "LEA address expression has no data dependency node",
                    } if not deps else {}
                    node = self.new_node("LEA", f"{ops[0]} = &({expr})", step, addr, deps, metadata)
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
                dst_v, dst_n, _ = self.eval_operand(ops[0], step)
                src_v, src_n, _ = self.eval_operand(ops[1], step)
                selected_v = src_v
                deps = [dst_n, src_n]
                metadata = {"scope": "OBSERVED_PATH"}
                record = self.trace64_current_record
                if record and record.get("flags_pre"):
                    cc = mnem[4:]
                    rflags = record.get("rflags_pre")
                    if rflags is not None:
                        take = evaluate_cc_from_rflags(cc, rflags)
                        flag_names = {
                            "z": ("zf",), "nz": ("zf",),
                            "c": ("cf",), "nc": ("cf",),
                            "a": ("cf", "zf"), "ae": ("cf",),
                            "b": ("cf",), "be": ("cf", "zf"),
                            "g": ("zf", "sf", "of"), "ge": ("sf", "of"),
                            "l": ("sf", "of"), "le": ("zf", "sf", "of"),
                            "s": ("sf",), "ns": ("sf",),
                            "o": ("of",), "no": ("of",),
                            "p": ("pf",), "np": ("pf",),
                        }.get(cc, ())
                        for flag in flag_names:
                            deps.append(self.trace_flag_node(flag, record["flags_pre"][flag], step))
                        selected_v = src_v if take else dst_v
                        metadata.update({
                            "predicate": cc.upper(), "predicate_value": take,
                            "predicate_source": "TRACE64",
                            "predicate_proof": "TRACE_ONLY",
                            "trace_rflags_pre": rflags,
                            "selected_operand": ops[1] if take else ops[0],
                        })
                node = self.new_node(mnem.upper(), f"{ops[0]} = conditional({ops[0]}, {ops[1]})", step, selected_v, deps, metadata)
                self.assign_dest(ops[0], selected_v, node, step)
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

    def build_consumers(self, node_id: int, *, include_addr: bool = False,
                        max_visits: int = 50000) -> dict[int, list[int]]:
        """Return dependency->consumer edges for one reachable sub-DAG."""
        consumers: dict[int, list[int]] = defaultdict(list)
        seen: set[int] = set()
        stack = [node_id]
        while stack and len(seen) < max_visits:
            nid = stack.pop()
            if nid < 0 or nid >= len(self.nodes) or nid in seen:
                continue
            seen.add(nid)
            for dep in self.data_deps(nid, include_addr=include_addr):
                consumers[dep].append(nid)
                stack.append(dep)
        return {nid: sorted(set(values)) for nid, values in consumers.items()}

    def classify_constness(self, node_id: int, *, include_addr: bool = False,
                           max_visits: int = 50000, expression_depth: int = 9) -> ConstProof:
        """Classify dependency closure without claiming all-path coverage.

        This phase intentionally does not simplify symbolic inputs. A later
        MBA/Z3 pass may promote ``INPUT_DEPENDENT`` to ``CONSTANT`` when it
        proves cancellation. Observed/unknown leaves remain proof blockers.
        """
        leaves, consts, truncated = self.collect_leaves(
            node_id, include_addr=include_addr, max_visits=max_visits
        )
        inputs: list[int] = []
        unknowns: list[int] = []
        for nid in leaves:
            kind = self.nodes[nid].kind
            if kind.startswith(("INPUT_", "TRACE_")):
                inputs.append(nid)
            else:
                unknowns.append(nid)

        value = self.nodes[node_id].value if 0 <= node_id < len(self.nodes) else None
        expression = self.expr_for(node_id, max_depth=expression_depth,
                                   include_addr=include_addr)
        if truncated or unknowns:
            status = Constness.UNKNOWN
            reason = "dependency closure contains unknown/observed leaves"
        elif inputs:
            status = Constness.INPUT_DEPENDENT
            reason = "symbolic input leaves remain; cancellation not attempted"
        else:
            status = Constness.CONSTANT
            reason = "all data dependencies resolve to constants"
        if truncated:
            reason += "; leaf walk truncated"

        consumers = self.build_consumers(
            node_id, include_addr=include_addr, max_visits=max_visits
        )
        blockers: list[ConstnessBlocker] = []
        cause_histogram: dict[str, int] = defaultdict(int)
        mnemonic_histogram: dict[str, int] = defaultdict(int)
        register_histogram: dict[str, int] = defaultdict(int)
        address_form_histogram: dict[str, int] = defaultdict(int)
        address_delta_histogram: dict[str, int] = defaultdict(int)
        address_cause_histogram: dict[str, int] = defaultdict(int)
        addressing_details: list[dict] = []
        for leaf in unknowns:
            node = self.nodes[leaf]
            metadata = node.metadata
            direct_consumers = consumers.get(leaf, [])
            kind = node.kind
            blocker_reason = metadata.get("reason")
            if not blocker_reason:
                blocker_reason = (
                    "observed/model gap" if kind.startswith(("OBSERVED_", "EXTERNAL_"))
                    else "unknown terminal dependency"
                )
            previous_instruction = metadata.get("previous_instruction", "")
            previous_mnemonic = previous_instruction.split(None, 1)[0].lower() if previous_instruction else "???"
            cause_class = "UNKNOWN"
            if kind == "LEA":
                cause_class = "ADDRESSING_ERROR"
            elif kind == "OBSERVED_REG_CHANGE":
                if previous_mnemonic in {"cmov", "cmove", "cmovne", "cmovz", "cmovnz", "seta", "setae", "setb", "setbe", "sete", "setne", "adc", "sbb", "rcl", "rcr"} or previous_mnemonic.startswith(("cmov", "set")):
                    cause_class = "FLAGS_NOT_MODELED"
                elif previous_mnemonic in {"movsx", "movsxd", "shl", "shr", "sar", "rol", "ror"}:
                    cause_class = "WIDTH_ERROR"
                elif previous_mnemonic == "movzx" and any(high in previous_instruction.lower() for high in (" ah", " bh", " ch", " dh")):
                    cause_class = "PARTIAL_REGISTER"
                elif previous_mnemonic == "mov" and "[" in previous_instruction:
                    cause_class = "ADDRESSING_ERROR"
                else:
                    cause_class = "UNSUPPORTED_INSTRUCTION"
                mnemonic_histogram[previous_mnemonic] += 1
                register_histogram[metadata.get("register", "???")] += 1
            cause_histogram[cause_class] += 1
            expected = metadata.get("expected_value")
            observed = metadata.get("observed_value")
            address_audit = metadata.get("address_audit", {})
            if address_audit and self.trace64_audit_index:
                trace_key = (
                    address_audit.get("rip"),
                    normalize_instruction_key(address_audit.get("instruction", "")),
                )
                candidates = self.trace64_audit_index.get(trace_key, [])
                occurrence = address_audit.get("occurrence")
                record = candidates[occurrence] if occurrence is not None and occurrence < len(candidates) else None
                address_audit = dict(address_audit)
                address_audit["observed_accesses"] = [] if record is None else record["accesses"]
                address_audit["observed_access_count"] = 0 if record is None else len(record["accesses"])
                address_audit["match"] = "SEQUENTIAL_ALIGNMENT" if record is not None else (
                    "RIP_ONLY_AMBIGUOUS" if len(candidates) != 1 else "RIP_ONLY_AMBIGUOUS"
                )
                if record is not None and len(record["accesses"]) == 1:
                    observed_access = record["accesses"][0]
                    address_audit["observed_kind"] = observed_access["kind"]
                    address_audit["observed_size"] = observed_access["size"]
                    address_audit["observed_ea"] = observed_access["address"]
                    address_audit["trace_base_value"] = record["regs"].get(address_audit.get("base"))
                    address_audit["trace_index_value"] = record["regs"].get(address_audit.get("index"))
                    address_audit["trace_rsp"] = record["regs"].get("rsp")
                    modeled_ea = address_audit.get("modeled_ea")
                    if modeled_ea is not None:
                        delta = (observed_access["address"] - modeled_ea) & MASK64
                        if delta >= (1 << 63):
                            delta -= 1 << 64
                        address_audit["delta"] = delta
                    if address_audit.get("base") == "rsp" and address_audit.get("trace_rsp") is not None:
                        observed_rsp_offset = (observed_access["address"] - address_audit["trace_rsp"]) & MASK64
                        if observed_rsp_offset >= (1 << 63):
                            observed_rsp_offset -= 1 << 64
                        address_audit["observed_rsp_offset"] = observed_rsp_offset
                        address_audit["normalized_delta"] = observed_rsp_offset - address_audit.get("displacement", 0)
                    base_match = address_audit.get("base") is None or record["regs"].get(address_audit["base"]) == address_audit.get("base_value")
                    index_match = address_audit.get("index") is None or record["regs"].get(address_audit["index"]) == address_audit.get("index_value")
                    if address_audit.get("base") == "rsp" and address_audit.get("normalized_delta") == 0:
                        address_audit["ea_cause"] = "EXACT_RSP_RELATIVE"
                    elif not base_match:
                        address_audit["ea_cause"] = "BASE_VALUE_MISMATCH"
                    elif not index_match:
                        address_audit["ea_cause"] = "INDEX_VALUE_MISMATCH"
                    elif address_audit.get("modeled_ea") != observed_access["address"]:
                        address_audit["ea_cause"] = "ADDRESS_FORMULA_ERROR"
                    else:
                        address_audit["ea_cause"] = "EXACT_MATCH"
                    if address_audit.get("ea_cause") == "BASE_VALUE_MISMATCH" and address_audit.get("base"):
                        address_audit["register_divergence"] = self.audit_register_divergence(
                            address_audit["base"], address_audit.get("rip"), address_audit.get("occurrence")
                        )
                        if address_audit["register_divergence"].get("comparison", {}).get("classification") == "STACK_RELATIVE_EQUIVALENT":
                            address_audit["ea_cause"] = "STACK_CONTEXT_EQUIVALENT"
                elif record is not None:
                    address_audit["ea_cause"] = "TRACE_ALIGNMENT_AMBIGUOUS"
                else:
                    address_audit["ea_cause"] = "TRACE_ALIGNMENT_AMBIGUOUS"
            if address_audit and cause_class == "ADDRESSING_ERROR":
                address_form_histogram[address_audit.get("addressing_form", "UNKNOWN")] += 1
                delta = address_audit.get("delta")
                normalized_delta = address_audit.get("normalized_delta")
                reported_delta = normalized_delta if normalized_delta is not None else delta
                address_delta_histogram["UNKNOWN" if reported_delta is None else fmt(reported_delta)] += 1
                address_cause = address_audit.get("ea_cause", "TRACE_ALIGNMENT_AMBIGUOUS")
                address_cause_histogram[address_cause] += 1
                detail = dict(address_audit)
                detail.update({"node": leaf, "change_rip": node.rip, "change_idx": node.idx, "change_instruction": node.ins})
                addressing_details.append(detail)
                if address_audit.get("ea_cause") in {
                    "EXACT_MATCH", "EXACT_RSP_RELATIVE", "STACK_CONTEXT_EQUIVALENT",
                }:
                    cause_histogram["ADDRESSING_ERROR"] -= 1
                    cause_class = "MEMORY_VALUE_PROVENANCE_GAP"
                    cause_histogram[cause_class] += 1
            blockers.append(ConstnessBlocker(
                node=leaf,
                kind=kind,
                rip=node.rip,
                idx=node.idx,
                instruction=node.ins,
                value=node.value,
                first_consumer=direct_consumers[0] if direct_consumers else None,
                consumer_count=len(direct_consumers),
                previous_idx=metadata.get("previous_idx"),
                previous_rip=metadata.get("previous_rip"),
                previous_instruction=metadata.get("previous_instruction", ""),
                expected_value=metadata.get("expected_value"),
                observed_value=metadata.get("observed_value"),
                address=metadata.get("address"),
                rsp_offset=metadata.get("rsp_offset"),
                reaching_def_available=False,
                writer_idx=None,
                writer_rip=None,
                cause_class=cause_class,
                xor_delta=None if expected is None or observed is None else expected ^ observed,
                sub_delta=None if expected is None or observed is None else observed - expected,
                register=metadata.get("register", ""),
                parsed_address_expr=metadata.get("parsed_address_expr", ""),
                address_audit=address_audit,
                reason=blocker_reason,
            ))

        input_kind_histogram: dict[str, int] = defaultdict(int)
        input_subject_histogram: dict[str, int] = defaultdict(int)
        for nid in inputs:
            input_node = self.nodes[nid]
            input_kind_histogram[input_node.kind] += 1
            subject = (input_node.metadata.get("register")
                       or input_node.metadata.get("slot")
                       or input_node.metadata.get("flag")
                       or input_node.text.split()[0])
            input_subject_histogram[subject] += 1

        sensitivity = self.input_sensitivity(
            node_id, leaves=leaves, consts=consts, unknowns=unknowns,
            include_addr=include_addr,
        )
        return ConstProof(
            status=status,
            value=value if status == Constness.CONSTANT else None,
            root=node_id,
            scope="OBSERVED_PATH",
            constant_closed=status == Constness.CONSTANT,
            constants=consts,
            inputs=inputs,
            unknowns=unknowns,
            blockers=blockers,
            observed_change_causes={
                "by_mnemonic": dict(sorted(mnemonic_histogram.items())),
                "by_register": dict(sorted(register_histogram.items())),
                "by_cause": dict(sorted(cause_histogram.items())),
            },
            input_histogram={
                "by_kind": dict(sorted(input_kind_histogram.items())),
                "by_subject": dict(sorted(input_subject_histogram.items())),
            },
            addressing_audit={
                "by_form": dict(sorted(address_form_histogram.items())),
                "by_delta": dict(sorted(address_delta_histogram.items())),
                "by_cause": dict(sorted(address_cause_histogram.items())) if "address_cause_histogram" in locals() else {},
                "details": addressing_details,
            },
            expression=expression,
            reason=reason,
            input_sensitivity=sensitivity,
        )

    def input_sensitivity(self, node_id: int, *, leaves: Optional[list[int]] = None,
                          consts: Optional[list[int]] = None,
                          unknowns: Optional[list[int]] = None,
                          include_addr: bool = False) -> dict:
        """Report structural input reachability without claiming cancellation.

        A leaf is only marked ``cancelled`` after an algebraic/symbolic pass
        proves that changing it cannot change the root. This first pass is
        intentionally conservative and reports reachable inputs as
        ``UNPROVEN_INFLUENCE``.
        """
        if leaves is None or consts is None or unknowns is None:
            leaves, consts, truncated = self.collect_leaves(node_id, include_addr=include_addr)
            if truncated:
                unknowns = list(unknowns or [])
        del consts
        inputs = []
        for nid in leaves:
            node = self.nodes[nid]
            if not node.kind.startswith(("INPUT_", "TRACE_")):
                continue
            subject = node.metadata.get("slot") or node.metadata.get("register") or node.text
            inputs.append({
                "node": nid,
                "kind": node.kind,
                "subject": subject,
                "value_observed": node.value,
                "status": "UNPROVEN_INFLUENCE",
            })
        unknown_items = [
            {"node": nid, "kind": self.nodes[nid].kind, "text": self.nodes[nid].text}
            for nid in (unknowns or [])
        ]
        return {
            "syntactic_inputs": len(inputs),
            "unknown_inputs": len(unknown_items),
            "potentially_influential": inputs,
            "influential_inputs": [],
            "cancelled_inputs": [],
            "unknown": unknown_items,
            "constant_for_all_inputs": not inputs and not unknown_items,
            "status": "UNPROVEN" if inputs or unknown_items else "PROVEN_CONSTANT",
            "method": "structural_reachability_only",
        }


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


def load_trace64_ea_audit(path: Path, rip_filter: Optional[set[int]] = None,
                          max_idx: Optional[int] = None) -> dict[tuple[int, str], list[dict]]:
    """Reuse the V23 trace64 reader as an audit-only memory oracle."""
    if path.suffix.lower() == ".jsonl":
        records: list[dict] = []
        index: dict[tuple[int, str], list[dict]] = defaultdict(list)
        with path.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if not line.strip():
                    continue
                if rip_filter and not any(f'"rip":"{rip:016X}"' in line for rip in rip_filter):
                    continue
                event = json.loads(line)
                if max_idx is not None and isinstance(event.get("idx"), int) and event["idx"] > max_idx:
                    break
                rip = parse_int(event.get("rip"))
                if rip is None:
                    continue
                instruction = event.get("ins", "")
                accesses = []
                for access in event.get("memory", []):
                    accesses.append({
                        "address": parse_int(access.get("ea") or access.get("address")),
                        "size": access.get("size"),
                        "kind": access.get("access", "unknown"),
                        "old": parse_int(access.get("old")),
                        "new": parse_int(access.get("new")),
                    })
                records.append({
                    "idx": event.get("idx"),
                    "tid": event.get("tid"),
                    "rip": rip,
                    "instruction": instruction,
                    "regs": {name: parse_int(value) for name, value in event.get("pre_regs", {}).items()},
                    "post_regs": {name: parse_int(value) for name, value in event.get("post_regs", {}).items()},
                    "rflags_pre": parse_int(event.get("rflags_pre")),
                    "flags_pre": event.get("flags_pre", {}),
                    "accesses": accesses,
                })
        shadow: dict[tuple[int, int], dict] = {}
        for record in records:
            provenance = []
            tid = record.get("tid", 0)
            for access in record["accesses"]:
                address = access.get("address")
                size = access.get("size") or 1
                writers = {shadow.get((tid, address + offset), {}).get("token")
                           for offset in range(size)} if address is not None else set()
                writers.discard(None)
                if access.get("kind") in {"read", "readwrite"}:
                    if len(writers) == 1 and all((tid, address + offset) in shadow for offset in range(size)):
                        status = "UNIQUE_REACHING_DEF"
                    elif not writers:
                        status = "LIVE_ON_ENTRY"
                    else:
                        status = "MIXED_BYTE_DEFS"
                    provenance.append({"status": status, "writers": sorted(writers)})
                else:
                    provenance.append({"status": "NOT_A_READ", "writers": []})
                if access.get("kind") in {"write", "readwrite"} and address is not None:
                    token = (record["idx"], record["rip"], record["instruction"])
                    for offset in range(size):
                        shadow[(tid, address + offset)] = {"token": token}
            record["memory_provenance"] = provenance
            key = (record["rip"], normalize_instruction_key(record["instruction"]))
            index[key].append(record)
        return index
    from apply_pe_patches_v23 import _iter_trace64_steps

    records: list[dict] = []
    for step in _iter_trace64_steps(path):
        if max_idx is not None and step.idx > max_idx:
            break
        accesses = []
        for access in step.mem:
            accesses.append({
                "address": access.address,
                "size": access.size,
                "kind": access.kind,
                "old": access.old,
                "new": access.new,
            })
        records.append({
            "idx": step.idx,
            "tid": step.tid,
            "rip": step.rip,
            "instruction": step.ins,
            "regs": dict(step.regs),
            "post_regs": {},
            "accesses": accesses,
        })
    index: dict[tuple[int, str], list[dict]] = defaultdict(list)
    for pos, record in enumerate(records):
        if pos + 1 < len(records) and records[pos + 1]["tid"] == record["tid"]:
            record["post_regs"] = dict(records[pos + 1]["regs"])
        key = (record["rip"], normalize_instruction_key(record["instruction"]))
        index[key].append(record)
    return index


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
    # BooleanOptionalAction was added after the Python version used by the
    # analysis environment; this flag is only meaningful when --at-rip is set.
    ap.add_argument("--stop-at-rip", action="store_true", default=True,
                    help="com --at-rip, para no primeiro match depois de gerar explain; default=true")
    ap.add_argument("--dump-nodes", action="store_true", help="gera .nodes.csv; pode ficar grande")
    ap.add_argument("--dump-writes", action="store_true", help="gera .writes.csv; pode ficar grande")
    ap.add_argument("--max-hit-lines", type=int, default=20000, help="limite de linhas em .hits.txt")
    ap.add_argument("--chain-max-steps", type=int, default=180, help="max linhas no .chain.txt")
    ap.add_argument("--leaf-max-visits", type=int, default=50000, help="max nós visitados para .leaves.txt")
    ap.add_argument("--expr-depth", type=int, default=9, help="profundidade da expressão compacta")
    ap.add_argument("--include-addr-origin", action="store_true", help="inclui origem de ADDR/RSP nas visões compactas")
    ap.add_argument("--no-compact-views", action="store_true", help="não gera .chain/.leaves/.expr")
    ap.add_argument("--classify-constness", action="store_true",
                    help="classifica as raízes explicadas sem simplificação simbólica")
    ap.add_argument("--trace64-audit", help=".trace64 usado apenas para auditar EAs observadas")
    ap.add_argument("--require-trace64", action="store_true",
                    help="falha se Trace64 nao for fornecido; torna-o fonte autoritativa")
    ap.add_argument("--trace64-rip", action="append", help="RIP para limitar a auditoria trace64; pode repetir")
    ap.add_argument("--trace64-max-idx", type=int, help="limita o prefixo de eventos Trace64 auditado")
    ap.add_argument("--image-base", help="base VA da imagem para classificar leituras estaticas")
    ap.add_argument("--image-size", help="tamanho da imagem para classificar leituras estaticas")
    args = ap.parse_args()
    if args.require_trace64 and not args.trace64_audit:
        ap.error("--require-trace64 exige --trace64-audit")

    out_prefix = Path(args.out_prefix)
    if out_prefix.parent and str(out_prefix.parent) not in ("", "."):
        out_prefix.parent.mkdir(parents=True, exist_ok=True)

    prov = Provenance(
        image_base=parse_int(args.image_base) if args.image_base else None,
        image_size=parse_int(args.image_size) if args.image_size else None,
    )
    trace_policy = "TRACE64_AUTHORITATIVE" if args.trace64_audit else "STEPS_FALLBACK"
    if args.trace64_audit:
        rip_filter = {parse_int(value) for value in (args.trace64_rip or [])}
        prov.trace64_audit_index = load_trace64_ea_audit(Path(args.trace64_audit), rip_filter or None, args.trace64_max_idx)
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
            model_before = dict(prov.reg_value)
            origin_before = dict(prov.reg_origin)
            prov.trace64_current_record = prov.trace64_record_for(st)
            prov.process_instruction(st)
            prov.note_step(st, model_before, origin_before)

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

    if args.classify_constness:
        classifications = []
        for label, nid in chain_roots:
            proof = prov.classify_constness(
                nid,
                include_addr=args.include_addr_origin,
                max_visits=args.leaf_max_visits,
                expression_depth=args.expr_depth,
            )
            item = proof.as_dict()
            item["label"] = label
            classifications.append(item)
        out_prefix.with_suffix(".const.json").write_text(
            json.dumps(classifications, indent=2), encoding="utf-8"
        )
        const_lines = ["CONSTNESS CLASSIFICATION"]
        for item in classifications:
            const_lines.extend([
                f"{item['label']} root=#{item['root']}",
                f"status={item['status']}",
                f"value={item['value_hex'] or '-'}",
                f"scope={item['scope']}",
                f"constant_closed={item['constant_closed']}",
                f"const_leaves={len(item['constants'])} input_leaves={len(item['inputs'])} unknown_leaves={len(item['unknowns'])}",
                f"blockers={len(item['blockers'])}",
                "blocker_histogram=" + ", ".join(f"{k}={v}" for k, v in item["blocker_histogram"].items()),
                "observed_change_causes=" + json.dumps(item["observed_change_causes"], sort_keys=True),
                "input_histogram=" + json.dumps(item["input_histogram"], sort_keys=True),
                "addressing_audit=" + json.dumps(item["addressing_audit"], sort_keys=True),
                f"reason={item['reason']}",
                f"expression={item['expression']}",
                "",
            ])
            for blocker in item["blockers"]:
                const_lines.extend([
                    f"BLOCKER #{blocker['node']} {blocker['kind']}",
                    f"  rip={fmt(blocker['rip'])} idx={blocker['idx']} instruction={blocker['instruction']}",
                    f"  value={fmt(blocker['value'])} first_consumer={blocker['first_consumer']} consumer_count={blocker['consumer_count']}",
                    f"  previous={fmt(blocker['previous_rip'])} idx={blocker['previous_idx']} instruction={blocker['previous_instruction']}",
                    f"  expected={fmt(blocker['expected_value'])} observed={fmt(blocker['observed_value'])}",
                    f"  cause_class={blocker['cause_class']} xor_delta={fmt(blocker['xor_delta'])} sub_delta={blocker['sub_delta']}",
                    f"  address={fmt(blocker['address'])} rsp_offset={blocker['rsp_offset']}",
                    f"  address_audit={json.dumps(blocker['address_audit'], sort_keys=True)}",
                    f"  reaching_def_available={blocker['reaching_def_available']} writer={fmt(blocker['writer_rip'])}",
                    f"  reason={blocker['reason']}",
                    "",
                ])
                if blocker["kind"] == "LEA":
                    const_lines.append(f"  parsed_address_expr={blocker.get('parsed_address_expr', '')}")
        out_prefix.with_suffix(".const.txt").write_text(
            "\n".join(const_lines), encoding="utf-8"
        )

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
        f"trace_source_policy={trace_policy}\n"
        f"dump_nodes={args.dump_nodes}\n"
        f"dump_writes={args.dump_writes}\n"
        f"outputs:\n"
        f"  {out_prefix.with_suffix('.hits.txt')}\n"
        f"  {out_prefix.with_suffix('.explain.txt')}\n"
         f"  {out_prefix.with_suffix('.warnings.txt')}\n"
         + (f"  {out_prefix.with_suffix('.const.json')}\n" if args.classify_constness else "")
         + (f"  {out_prefix.with_suffix('.const.txt')}\n" if args.classify_constness else "")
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
