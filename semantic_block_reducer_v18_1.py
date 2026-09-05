#!/usr/bin/env python3
"""V18.1 semantic reducer: proof-correct MacroIR/MemorySSA and conservative recovery.

The reducer is deliberately read-only.  It never patches the PE.  It consumes
Trace64/semantic-events/control events plus the existing V23 semantic detectors
and turns the observed execution into a compact, proof-aware semantic program.

Core contracts
--------------
* Dynamic repetition is folded *before* semantic lowering.  One representative
  iteration is lowered and the remaining occurrences are represented by LoopIR.
* Frame-local memory is SSA-versioned.  A load is linked to its unique reaching
  MemoryDef when one exists; frame-local stores are not automatically observable
  roots.
* Existing V23 macro detectors are imported as MacroIR.  Only macro families
  whose relevant live-outs/side-effects can be represented by this reducer are
  collapsed; the rest remain catalog annotations.
* TRACE_ONLY/TRACE_CORROBORATED facts never become rewrite constants by default.
  STATIC_PROVEN/ALGEBRAIC_PROVEN constants may fold the IR.
* Algebraic cancellation is local and proof-driven (x^x, x-x, x&0, etc.).
* V9 emits two views of the same IR: audit/ keeps the faithful V6-style
  statement trace, while functions/ is a semantic-compression view.
* Direct jump threading is hidden only in the compact view; indirect jumps are
  preserved as dispatch/switch candidates with the observed target.
* JCCs become named predicates with static target + observed taken/not-taken.
* Algebraically constant flag producers (TEST x,0 / CMP x,x / constant TEST/CMP)
  are eliminated from the effective decision frontier.  Syntactic inputs remain
  audit metadata while effective_inputs reflects dependencies after folding.
* Optional address hints are navigation-only USER_HINT_UNVERIFIED metadata.
* FLAGS are reasoned per architectural bit when possible.  TEST always proves
  CF=OF=0 even if its value result is symbolic, allowing JAE/JB/JNO/JO elimination.
* Exact LEA address arithmetic is folded so constant `jmp reg` targets become
  ENCODED_DIRECT rather than fake computed dispatches.
* Prologue-shaped stack owners (`push...; sub/lea rsp`) are detected structurally.
  `[rsp+index+boundary_delta]` becomes FRAME_BOUNDARY_* first; semantic parent
  promotion is deliberately separate and proof-gated, and
  PUSHFQ state frames expose saved_entry_rflags when addressed exactly.
* Output .c files are pseudo-C/audit artifacts, not intended to compile.

Typical run (75k benchmark):
    python semantic_block_reducer_v18_1.py \
      --trace64 out/steps_full_trace.trace64 \
      --semantic-events out/triton_trace64_full/semantic_events.jsonl \
       --events-csv out/callstack_v11_trace64.events.csv \
      --facts-json v23_detailed_facts.json \
      --frames 5,7,9,11 \
       --out-dir pseudo-v18

Frame 3 is automatically repeat-folded when selected.  Recovery is staged and
memory-scaled; use ``--recovery-level``/``--stop-after`` for diagnostics.

The first V23 macro scan is intentionally cached because it is a full Trace64
pass.  Later reducer runs reuse <out-dir>/cache/v23_semantic_macros.json.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import math
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

try:
    import collapse_jumps_callstack_v11 as cf
except Exception:  # self-test can run without the calltree module
    cf = None

try:
    from semantic_fact_engine_v23 import FactKind, ProofLevel, SemanticFactEngine
except Exception:  # pragma: no cover - useful when running --self-test in isolation
    FactKind = ProofLevel = SemanticFactEngine = None

try:
    import apply_pe_patches_v23 as v23
except Exception:
    v23 = None

MASK64 = (1 << 64) - 1
FNV64_PRIME = 0x100000001B3
FNV64_DIAGNOSTIC_SAMPLE_LIMIT = 512
V18_VERSION = "18.1"
BINARY_OPS = frozenset({
    "ADD", "SUB", "MUL", "AND", "OR", "XOR", "SHL", "LSHR", "ASHR",
    "ROL", "ROR", "XNOR",
})
PROOF_RANK = {
    "UNKNOWN": 0,
    "TRACE_ONLY": 1,
    "TRACE_CORROBORATED": 2,
    "ALGEBRAIC_PROVEN": 3,
    "STATIC_PROVEN": 4,
}

ARITH = {
    "add": "ADD", "sub": "SUB", "imul": "MUL", "mul": "MUL",
    "and": "AND", "or": "OR", "xor": "XOR", "not": "NOT",
    "neg": "NEG", "inc": "ADD", "dec": "SUB",
    "shl": "SHL", "shr": "LSHR", "sar": "ASHR",
    "rol": "ROL", "ror": "ROR", "mov": "COPY", "movabs": "COPY",
    "movzx": "ZEXT", "movsxd": "SEXT", "movsx": "SEXT", "lea": "ADD",
}

CALL_ARG_REGS = ("rcx", "rdx", "r8", "r9")
RECOVERY_LEVELS = ("none", "canonical", "predicates", "templates", "full")
STOP_AFTER = ("rows", "lower", "canonical", "predicates", "templates", "render")


def rss_checkpoint(label: str, **metrics: Any) -> None:
    """Emit a cheap, flushed checkpoint suitable for `/usr/bin/time` runs."""
    rss_kb = None
    try:
        with open("/proc/self/status", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
    except (OSError, ValueError):
        pass
    fields = {"stage": label, "rss_kb": rss_kb, **metrics}
    print("[V18 RSS] " + json.dumps(fields, sort_keys=True), flush=True)


def _bounded_provenance(values: Iterable[Any], limit: int = 8) -> tuple[Any, ...]:
    """Keep first/last/sample provenance without repeatedly growing tuples."""
    out: list[Any] = []
    seen: set[Any] = set()
    for value in values:
        try:
            key = value
            hash(key)
        except TypeError:
            key = repr(value)
        if key not in seen:
            seen.add(key)
            out.append(value)
    return tuple(out[:limit])


def _record(meta: dict[str, Any], key: str, value: Any, limit: int = 8) -> None:
    """Bound report-only per-node records; the IR remains complete."""
    records = meta[key]
    if len(records) < limit:
        records.append(value)
    meta.setdefault(f"{key}_count", 0)
    meta[f"{key}_count"] += 1


def _id_summary(values: Iterable[Any], limit: int = 16) -> dict[str, Any]:
    """Summarize a potentially large ID collection without losing its identity."""
    unique = sorted(set(values), key=repr)
    return {
        "count": len(unique),
        "samples": unique[:limit],
        "fingerprint": hashlib.sha256(repr(tuple(unique)).encode("utf-8")).hexdigest()[:24],
    }

FLAG_WRITER_MNEMS = {
    "add", "sub", "adc", "sbb", "cmp", "test", "and", "or", "xor",
    "imul", "mul", "neg", "inc", "dec", "bt", "bts", "btr", "btc",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr",
    "clc", "stc", "cmc", "popfq", "popfd", "sahf",
}


# ---------------------------------------------------------------------------
# Typed model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MemoryIdentity:
    kind: str
    frame: int | None = None
    slot: int | None = None
    version: int | None = None
    address: int | None = None
    writer_idx: int | None = None
    writer_rip: int | None = None

    def base_key(self) -> tuple:
        if self.kind == "FRAME_LOCAL":
            return (self.kind, self.frame, self.slot)
        return (self.kind, self.address)


@dataclass
class SemNode:
    id: int
    op: str
    width: int
    args: tuple[int, ...] = ()
    proof: str = "TRACE_CORROBORATED"
    scope: str = "OBSERVED_PATH"
    origin_rips: tuple[int, ...] = ()
    origin_indices: tuple[tuple[int, int], ...] = ()
    validation: str = "UNVALIDATED"
    memory_identity: MemoryIdentity | None = None
    observed_value: int | None = None
    text: str = ""
    domain: tuple[int, ...] | None = None
    region: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    value_kind: str = "INTEGER"


@dataclass
class V7Frame:
    frame_id: int
    tid: int
    parent_frame_id: int
    depth: int
    callsite: int
    target: int
    start_idx: int
    end_idx: int | None = None
    ret_src: int | None = None
    closed_by: str = ""


@dataclass
class RepeatRegion:
    tid: int
    frame_id: int
    repeat_count: int
    occurrence_ranges: tuple[tuple[int, int], ...]
    representative_start_idx: int
    representative_end_idx: int
    after_repeat_idx: int
    representative_dynamic_instructions: int
    total_dynamic_instructions: int
    structural_hash: str
    event_body_length: int
    verification: str = "STRUCTURAL_ONLY"

    @property
    def region_id(self) -> str:
        return f"loop_f{self.frame_id}_{self.representative_start_idx}"


@dataclass
class MacroSpec:
    group: str
    kind: str
    start_rip: int
    end_rip: int | None
    proof: str
    expression: str
    input_regs: tuple[str, ...] = ()
    output_regs: tuple[str, ...] = ()
    collapsible: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.group}:0x{self.start_rip:X}:0x{(self.end_rip or 0):X}"


@dataclass(frozen=True)
class ShiftCountNF:
    """A count normal form; relation proof is not proof of a source value."""
    source: int | None
    coefficient: int
    bias: int
    relation_proof: str
    normalization_status: str
    provenance: tuple[dict[str, Any], ...] = ()
    opaque_op: str | None = None
    opaque_node: int | None = None
    reason: str | None = None
    terms: tuple[tuple[int, int], ...] = ()
    count_node: int | None = None
    count_node_op: str | None = None
    count_modulus: int | None = None
    macro_group: str | None = None
    encoded_imm: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source, "coefficient": self.coefficient, "bias": self.bias,
            "normalized_source": self.source, "normalized_coefficient": self.coefficient,
            "normalized_bias": self.bias, "normalized_terms": {str(k): v for k, v in self.terms},
            "relation_proof": self.relation_proof,
            "normalization_status": self.normalization_status,
            "provenance": list(self.provenance), "opaque_op": self.opaque_op,
            "opaque_node": self.opaque_node, "reason": self.reason,
            "count_node": self.count_node, "count_node_op": self.count_node_op,
            "count_modulus": self.count_modulus, "macro_group": self.macro_group,
            "encoded_imm": self.encoded_imm,
        }


@dataclass
class ShiftCountExprNF:
    terms: dict[int, int]
    bias: int
    relation_proof: str
    normalization_status: str
    provenance: list[dict[str, Any]] = field(default_factory=list)
    opaque_op: str | None = None
    opaque_node: int | None = None
    reason: str | None = None


@dataclass
class CancellationEvent:
    op: str
    input_nodes: tuple[int, ...]
    result_node: int
    reason: str
    origin_rip: int | None = None


@dataclass
class MemoryDef:
    node_id: int
    value_node: int
    identity: MemoryIdentity
    size: int
    idx: int
    rip: int
    region: str | None = None


@dataclass
class MemoryUse:
    node_id: int
    identity: MemoryIdentity
    size: int
    idx: int
    rip: int
    resolution: str
    writer_nodes: tuple[int, ...] = ()
    writer_indices: tuple[int, ...] = ()
    writer_rips: tuple[int, ...] = ()
    region: str | None = None
    source: str = "instruction"


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def parse_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return None


def parse_asm_int(value: Any) -> int | None:
    """Parse an integer token from Intel-style disassembly.

    Bare numeric operands in x64dbg/Triton disassembly are conventionally hex
    (e.g. `sub rsp,598` means 0x598), unlike generic JSON numeric fields.
    """
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip().replace("`", "")
    if not text:
        return None
    sign = -1 if text.startswith("-") else 1
    if text[:1] in "+-":
        text = text[1:]
    try:
        if text.lower().startswith("0x"):
            return sign * int(text, 16)
        if re.fullmatch(r"[0-9a-fA-F]+", text):
            return sign * int(text, 16)
    except ValueError:
        return None
    return None


def signed64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value & (1 << 63) else value


def canonical_reg(name: str) -> str:
    name = (name or "").lower()
    aliases = {
        "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
        "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
        "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
        "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
        "esi": "rsi", "si": "rsi", "sil": "rsi",
        "edi": "rdi", "di": "rdi", "dil": "rdi",
        "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
        "esp": "rsp", "sp": "rsp", "spl": "rsp",
    }
    if name in aliases:
        return aliases[name]
    m = re.fullmatch(r"r(\d+)(?:d|w|b)", name)
    return f"r{m.group(1)}" if m else name


def reg_width(name: str) -> int:
    n = (name or "").lower()
    if n in {"al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl"} or re.fullmatch(r"r\d+b", n):
        return 8
    if n in {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"} or re.fullmatch(r"r\d+w", n):
        return 16
    if n.startswith("e") and len(n) == 3 or re.fullmatch(r"r\d+d", n):
        return 32
    return 64


def exact_reg_for_width(parent: str, width: int) -> str:
    parent = canonical_reg(parent)
    legacy = {
        "rax": {8: "al", 16: "ax", 32: "eax", 64: "rax"},
        "rbx": {8: "bl", 16: "bx", 32: "ebx", 64: "rbx"},
        "rcx": {8: "cl", 16: "cx", 32: "ecx", 64: "rcx"},
        "rdx": {8: "dl", 16: "dx", 32: "edx", 64: "rdx"},
        "rsi": {8: "sil", 16: "si", 32: "esi", 64: "rsi"},
        "rdi": {8: "dil", 16: "di", 32: "edi", 64: "rdi"},
        "rbp": {8: "bpl", 16: "bp", 32: "ebp", 64: "rbp"},
        "rsp": {8: "spl", 16: "sp", 32: "esp", 64: "rsp"},
    }
    if parent in legacy:
        return legacy[parent].get(width, parent)
    m = re.fullmatch(r"r(\d+)", parent)
    if m:
        suffix = {8: "b", 16: "w", 32: "d", 64: ""}.get(width, "")
        return f"r{m.group(1)}{suffix}"
    return parent


def sanitize_ident(text: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", text or "")
    out = re.sub(r"_+", "_", out).strip("_")
    return out or "value"


def proof_max(*values: str) -> str:
    return max(values, key=lambda x: PROOF_RANK.get(x, 0)) if values else "UNKNOWN"


def proof_min(*values: str) -> str:
    return min(values, key=lambda x: PROOF_RANK.get(x, 0)) if values else "UNKNOWN"


def proof_allows_const_fold(proof: str, allow_trace_fold: bool = False) -> bool:
    if proof in {"STATIC_PROVEN", "ALGEBRAIC_PROVEN"}:
        return True
    return allow_trace_fold and proof == "TRACE_CORROBORATED"


def proof_allows_semantic_rewrite(proof: str) -> bool:
    """Allow only identities proven independently of one observed value."""
    return proof in {"STATIC_PROVEN", "ALGEBRAIC_PROVEN"}


def macro_relation_proof(node: SemNode) -> str:
    details = node.metadata.get("details") or {}
    explicit = details.get("relation_proof") or node.metadata.get("relation_proof")
    if explicit in PROOF_RANK:
        return str(explicit)
    if str(explicit).lower() in {"structural_proof", "exact_macro", "algebraic", "architectural"}:
        return "ALGEBRAIC_PROVEN"
    if details.get("relation_proven") is True:
        return "ALGEBRAIC_PROVEN"
    # A catalog span's node proof is observational unless it explicitly carries
    # an identity proof; do not silently turn value provenance into rewrite proof.
    return "MACRO_RELATION_PROOF_AMBIGUOUS" if node.proof == "TRACE_CORROBORATED" else node.proof


def first_idx(node: SemNode) -> int:
    return min((idx for _, idx in node.origin_indices), default=1 << 60)


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------

class FactDB:
    """Proof-aware fact adapter for v23_detailed_facts.json + V22 facts."""

    def __init__(self):
        self.raw_by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.engine = SemanticFactEngine() if SemanticFactEngine is not None else None
        self.loaded = 0
        self.conflicts: list[dict[str, Any]] = []

    def add_raw(self, fact: dict[str, Any]) -> None:
        kind = str(fact.get("kind", ""))
        subject = str(fact.get("subject", ""))
        if not kind or not subject:
            return
        self.raw_by_key[(kind, subject)].append(dict(fact))
        self.loaded += 1
        if self.engine is not None and FactKind is not None and ProofLevel is not None:
            try:
                fk = FactKind(kind)
                pf = ProofLevel(str(fact.get("proof", "UNKNOWN")))
            except Exception:
                return
            self.engine.add_fact(
                fk, subject, fact.get("value"), pf, str(fact.get("source", "facts-json")),
                rip=fact.get("rip"), hits=int(fact.get("hits") or 0), metadata=fact.get("metadata") or {},
            )

    def load_json(self, path: Path | None) -> None:
        if not path or not path.exists():
            return
        data = json.loads(path.read_text(encoding="utf-8"))
        facts = data.get("facts", []) if isinstance(data, dict) else data if isinstance(data, list) else []
        for fact in facts:
            if isinstance(fact, dict):
                self.add_raw(fact)
        if isinstance(data, dict):
            self.conflicts.extend(data.get("summary", {}).get("conflicts", []) or [])

    def ingest_v22_index(self, index: Any) -> int:
        count = 0
        for fact in getattr(index, "facts", {}).values():
            self.add_raw({
                "kind": "CONST",
                "subject": f"{fact.parent}@0x{fact.rip:X}",
                "value": fact.value,
                "proof": "TRACE_CORROBORATED",
                "source": getattr(fact, "provenance", "v22"),
                "rip": fact.rip,
                "hits": fact.hits,
                "metadata": {"width": fact.width, "v22_proof": fact.proof},
            })
            count += 1
        return count

    def best(self, kind: str, subject: str) -> dict[str, Any] | None:
        bucket = self.raw_by_key.get((kind, subject), [])
        if not bucket:
            return None
        values = {json.dumps(item.get("value"), sort_keys=True) for item in bucket}
        if len(values) != 1:
            return None
        return max(bucket, key=lambda x: PROOF_RANK.get(str(x.get("proof", "UNKNOWN")), 0))

    def best_reg_const(self, rip: int, reg: str) -> dict[str, Any] | None:
        return self.best("CONST", f"{canonical_reg(reg)}@0x{rip:X}")

    def summary(self) -> dict[str, Any]:
        by_kind = Counter(k for k, _ in self.raw_by_key)
        by_proof = Counter()
        for bucket in self.raw_by_key.values():
            for item in bucket:
                by_proof[str(item.get("proof", "UNKNOWN"))] += 1
        return {"facts": self.loaded, "by_kind": dict(by_kind), "by_proof": dict(by_proof), "conflicts": len(self.conflicts)}


# ---------------------------------------------------------------------------
# Structure + repeat detection
# ---------------------------------------------------------------------------

def load_control_csv(path: Path) -> list[cf.Event]:
    events: list[cf.Event] = []
    with path.open(newline="", encoding="utf-8", errors="replace") as stream:
        for row in csv.DictReader(stream):
            def hx(name: str) -> int | None:
                value = row.get(name, "")
                try:
                    return int(value, 16) if value else None
                except ValueError:
                    return None
            event = cf.Event(
                int(row["idx"]), row.get("raw", ""), hx("src") or 0,
                f"{row.get('mnem', '')} {row.get('op', '')}".strip(),
                {r: hx(r) or 0 for r in ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsp")},
            )
            event.mnem = row.get("mnem", "").lower()
            event.op = row.get("op", "")
            event.kind = row.get("kind", "UNKNOWN")
            event.target = hx("target")
            event.resolved = hx("resolved")
            event.target_reg = row.get("target_reg", "")
            event.target_name = row.get("target_name", "")
            event.branchdest = hx("branchdest")
            event.ret_to = hx("ret_to")
            event.actual_next_rip = hx("actual_next_rip")
            event.tid = int(row.get("tid") or 0)
            event.rflags = hx("rflags")
            if hasattr(event, "predicate_constant"):
                pc = row.get("predicate_constant", "")
                event.predicate_constant = None if pc == "" else bool(int(pc))
                event.predicate_proof = row.get("predicate_proof", "")
                event.predicate_reason = row.get("predicate_reason", "")
                event.flag_source_ins = row.get("flag_source_ins", "")
                event.observed_profile = row.get("observed_profile", "")
                event.profile_visits = int(row.get("profile_visits") or 0)
                event.profile_taken = int(row.get("profile_taken") or 0)
                event.profile_not_taken = int(row.get("profile_not_taken") or 0)
            events.append(event)
    return events


def reconstruct_thread_aware(events: list[cf.Event]) -> tuple[list[V7Frame], dict[int, V7Frame]]:
    stacks: dict[int, list[V7Frame]] = defaultdict(list)
    frames: list[V7Frame] = []
    by_id: dict[int, V7Frame] = {}
    next_id = 1
    for event in events:
        tid = event.tid or 0
        stack = stacks[tid]
        current = stack[-1] if stack else None
        event.depth_before = len(stack)
        event.frame_id_before = current.frame_id if current else 0
        event.parent_frame_id = current.parent_frame_id if current else -1
        if event.kind == "CALL" and event.resolved is not None:
            frame = V7Frame(
                next_id, tid, current.frame_id if current else 0, len(stack) + 1,
                event.src, event.resolved, event.idx,
            )
            frames.append(frame)
            by_id[next_id] = frame
            stack.append(frame)
            event.callsite_frame_id = next_id
            next_id += 1
        elif event.kind == "RET" and stack:
            frame = stack.pop()
            frame.end_idx = event.idx
            frame.ret_src = event.src
            frame.closed_by = "ret"
        event.depth_after = len(stack)
        event.frame_id_after = stack[-1].frame_id if stack else 0
    return frames, by_id


def build_blocks(events: list[cf.Event], frames: list[V7Frame]) -> list[cf.DynamicBlock]:
    compatible = [
        cf.Frame(f.frame_id, f.parent_frame_id, f.depth, f.callsite, f.target,
                 f.start_idx, f.end_idx, f.ret_src, None, f.closed_by)
        for f in frames
    ]
    return cf.build_dynamic_blocks(events, compatible)


def semantic_owner_spans(events: list[cf.Event]) -> list[tuple[int, int, int, int]]:
    """(start,end,tid,owner-frame), assigning gaps to the next control owner."""
    spans: list[tuple[int, int, int, int]] = []
    by_tid: dict[int, list[cf.Event]] = defaultdict(list)
    for event in events:
        by_tid[event.tid or 0].append(event)
    for tid, tev in by_tid.items():
        tev.sort(key=lambda e: e.idx)
        for pos, event in enumerate(tev):
            next_idx = tev[pos + 1].idx if pos + 1 < len(tev) else event.idx + 1
            spans.append((event.idx, event.idx, tid, event.frame_id_before))
            if event.idx + 1 < next_idx:
                owner = tev[pos + 1].frame_id_before if pos + 1 < len(tev) else event.frame_id_after
                spans.append((event.idx + 1, next_idx - 1, tid, owner))
    spans.sort(key=lambda x: (x[2], x[0]))
    return spans


def detect_event_repeat_regions(events: list[cf.Event]) -> list[RepeatRegion]:
    relevant = {"CALL", "RET", "INDIRECT_JMP_RESOLVED", "INDIRECT_JMP_UNRESOLVED", "COND_JMP", "CALL_RET_TRAMPOLINE"}
    by_frame: dict[tuple[int, int], list[cf.Event]] = defaultdict(list)
    for event in events:
        if event.kind in relevant:
            by_frame[(event.tid or 0, event.frame_id_before)].append(event)
    out: list[RepeatRegion] = []
    for (tid, frame_id), frame_events in by_frame.items():
        folded = cf.fold_repeated_sequences(frame_events, min_repeats=3, max_seq_len=12)
        cursor = 0
        for item in folded:
            length = len(item.seq)
            if item.repeat <= 1:
                cursor += length
                continue
            starts = [frame_events[cursor + occ * length].idx for occ in range(item.repeat)]
            after_pos = cursor + item.repeat * length
            after_repeat = frame_events[after_pos].idx if after_pos < len(frame_events) else frame_events[cursor + item.repeat * length - 1].idx + 1
            occurrence_ranges: list[tuple[int, int]] = []
            for pos, start in enumerate(starts):
                nxt = starts[pos + 1] if pos + 1 < len(starts) else after_repeat
                occurrence_ranges.append((start, nxt - 1))
            step = starts[1] - starts[0] if len(starts) > 1 else after_repeat - starts[0]
            out.append(RepeatRegion(
                tid=tid,
                frame_id=frame_id,
                repeat_count=item.repeat,
                occurrence_ranges=tuple(occurrence_ranges),
                representative_start_idx=occurrence_ranges[0][0],
                representative_end_idx=occurrence_ranges[0][1],
                after_repeat_idx=after_repeat,
                representative_dynamic_instructions=step,
                total_dynamic_instructions=after_repeat - starts[0],
                structural_hash=hashlib.sha256(repr(tuple(cf.event_sig(e) for e in item.seq)).encode()).hexdigest(),
                event_body_length=length,
            ))
            cursor += length * item.repeat
    return out


def repeat_skip_ranges(repeats: list[RepeatRegion], target_frames: set[int]) -> dict[int, list[tuple[int, int]]]:
    result: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for rep in repeats:
        if rep.frame_id in target_frames:
            result[rep.frame_id].extend(rep.occurrence_ranges[1:])
    merged: dict[int, list[tuple[int, int]]] = {}
    for frame_id, ranges in result.items():
        acc: list[list[int]] = []
        for start, end in sorted(ranges):
            if not acc or start > acc[-1][1] + 1:
                acc.append([start, end])
            else:
                acc[-1][1] = max(acc[-1][1], end)
        merged[frame_id] = [(a, b) for a, b in acc]
    return merged


def frame3_safe_enabled(selected_frames: set[int], requested: bool = False, disabled: bool = False) -> bool:
    """Keep the important frame bounded unless the caller explicitly opts out."""
    return bool(requested or (3 in selected_frames and not disabled))


def assert_useful_pseudo(text: str, frame_id: int, lowered: int) -> None:
    """Reject a report that lost its observable statement/dependency surface."""
    if lowered and not any(token in text for token in ("return ", "CALL_OBSERVED", "IF_OBSERVED", "GOTO_OBSERVED", "STORE(")):
        raise RuntimeError(f"frame {frame_id} lowered {lowered} rows but emitted no useful pseudo-C statements")


def in_ranges(idx: int, ranges: list[tuple[int, int]]) -> bool:
    if not ranges:
        return False
    starts = [a for a, _ in ranges]
    pos = bisect.bisect_right(starts, idx) - 1
    return pos >= 0 and idx <= ranges[pos][1]


def compact_semantic_row(row: dict[str, Any]) -> dict[str, Any]:
    """Keep only fields consumed by lowering and its audit/proof passes.

    Semantic events also contain register snapshots, instrumentation payloads and
    detector-specific fields that are never read here.  Retaining those nested
    dictionaries for every instruction was the dominant peak-memory cost of a
    large frame.  This is a projection, not a truncation of semantic inputs:
    every field used by ``lower_rows`` and stack/macro recovery is copied.
    """
    def compact_operand(value: Any, keys: tuple[str, ...]) -> dict[str, Any]:
        if not isinstance(value, dict):
            return {}
        return {key: value[key] for key in keys if key in value}

    out: dict[str, Any] = {}
    for key in ("idx", "tid", "rip", "next_rip", "ins", "mnem", "raw", "instruction_size", "written_regs", "read_regs"):
        if key in row:
            value = row[key]
            out[key] = list(value) if key.endswith("_regs") and value else value
    memory_keys = ("kind", "name", "width", "value", "ea", "size", "segment", "seg",
                   "offset", "base", "base_reg", "object_base", "index", "scale", "syntax_correlated", "syntax_proof")
    out["inputs"] = [compact_operand(x, memory_keys)
                     for x in (row.get("inputs") or []) if isinstance(x, dict)]
    out["loads"] = [compact_operand(x, ("ea", "size", "value", "old", "segment", "seg",
                                         "offset", "base", "base_reg", "object_base", "index", "scale", "syntax_correlated", "syntax_proof"))
                     for x in (row.get("loads") or []) if isinstance(x, dict)]
    out["stores"] = [compact_operand(x, ("ea", "size", "value", "old", "segment", "seg",
                                          "offset", "base", "base_reg", "object_base", "index", "scale", "syntax_correlated", "syntax_proof"))
                     for x in (row.get("stores") or []) if isinstance(x, dict)]
    changed = row.get("changed_regs")
    if isinstance(changed, dict):
        # Only the changed register names are consumed by lowering; old/new
        # values duplicate the trace snapshots and are not semantic inputs.
        out["changed_regs"] = {str(key): None for key in changed}
    pre_regs = row.get("pre_regs")
    if isinstance(pre_regs, dict) and "rsp" in pre_regs:
        out["pre_regs"] = {"rsp": pre_regs["rsp"]}
    validation = row.get("validation")
    if isinstance(validation, dict):
        out["validation"] = {key: validation[key] for key in
                              ("registers_ok", "stores_ok", "flags_ok") if key in validation}
    return out


def parse_memory_operand(operand: str) -> dict[str, Any] | None:
    """Parse one Intel memory operand without losing segment/base provenance.

    V12 accepts either a bare operand (``qword ptr gs:[0x18]``) or, when there
    is exactly one memory operand, a complete instruction string.  Syntax is
    structural evidence only; it never substitutes an observed EA.
    """
    text = str(operand or "").strip()
    if not text:
        return None

    # Some callers naturally have the whole disassembly line.  Resolve this
    # only when the instruction contains one unambiguous memory operand.
    if "[" in text and not re.match(r"(?i)^(?:(?:byte|word|dword|qword|tbyte|xmmword|ymmword|zmmword)\s+ptr\s+)?(?:(?:cs|ds|es|fs|gs|ss):)?\s*\[", text):
        try:
            mem_ops = [tok for tok in _split_operands(text) if "[" in tok and "]" in tok]
        except NameError:  # parser is defined before _split_operands
            mem_ops = []
        if len(mem_ops) != 1:
            return None
        text = mem_ops[0].strip()

    size_bits = None
    size_match = re.match(
        r"(?i)^(byte|word|dword|qword|tbyte|xmmword|ymmword|zmmword)\s+ptr\s+(.*)$",
        text,
    )
    if size_match:
        size_name, text = size_match.group(1).lower(), size_match.group(2).strip()
        size_bits = {
            "byte": 8, "word": 16, "dword": 32, "qword": 64, "tbyte": 80,
            "xmmword": 128, "ymmword": 256, "zmmword": 512,
        }[size_name]

    segment = None
    match = re.match(r"(?i)^(?P<seg>cs|ds|es|fs|gs|ss):(?P<body>.*)$", text)
    if match:
        segment, text = match.group("seg").upper(), match.group("body").strip()

    bracket = re.fullmatch(r"\[([^]]+)\]", text)
    if not bracket:
        return None
    body = bracket.group(1).replace(" ", "").lower()
    base = index = None
    scale = 1
    displacement = 0
    terms = re.findall(r"[+-]?[^+-]+", body)
    for raw_term in terms:
        sign = -1 if raw_term.startswith("-") else 1
        term = raw_term[1:] if raw_term[:1] in "+-" else raw_term
        reg_scale = re.fullmatch(r"([a-z][a-z0-9]*)(?:\*(1|2|4|8))?", term)
        if reg_scale:
            reg, factor = reg_scale.groups()
            valid_regs = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip"} | {f"r{x}" for x in range(8, 16)}
            if reg not in valid_regs or sign < 0:
                return None
            if reg == "rip":
                if base is not None:
                    return None
                base = "rip"
            elif factor:
                if index is not None:
                    return None
                index, scale = reg, int(factor)
            elif base is None:
                base = reg
            elif index is None:
                index = reg
            else:
                return None
        else:
            value = parse_asm_int(term)
            if value is None:
                return None
            displacement += sign * value
    return {
        "segment": segment,
        "base": base,
        "base_reg": base if base not in {None, "rip"} else None,
        "index": index,
        "scale": scale,
        "disp": displacement,
        "offset": displacement,
        "rip_relative": base == "rip",
        "size_bits": size_bits,
        "syntax": operand,
        "proof": "ASSEMBLY_OPERAND_STRUCTURAL",
    }


def _memory_syntax_operands(ins: str) -> list[tuple[int, dict[str, Any]]]:
    out: list[tuple[int, dict[str, Any]]] = []
    for pos, token in enumerate(_split_operands(str(ins or ""))):
        if "[" not in token:
            continue
        parsed = parse_memory_operand(token)
        if parsed is not None:
            out.append((pos, parsed))
    return out


def _memory_operand_is_read(ins: str, mnem: str) -> bool:
    """Conservatively decide whether the unique syntactic memory operand is read."""
    mem_ops = _memory_syntax_operands(ins)
    if len(mem_ops) != 1:
        return False
    pos, _syntax = mem_ops[0]
    m = str(mnem or "").lower()
    if m == "lea":
        return False
    # Plain MOV-family memory destinations are writes only.  Other operand-0
    # forms used by CMP/TEST/RMW instructions are genuine reads.
    if pos == 0 and m in {"mov", "movabs", "movzx", "movsx", "movsxd"}:
        return False
    return True


def _enrich_row_memory_syntax(row: dict[str, Any]) -> int:
    """Attach unambiguous assembly addressing structure to event memory records.

    This repairs metadata lost by the semantic-event producer while preserving
    syntax and runtime EA as separate evidence.  No absolute EA is decoded into
    a base/object identity here.
    """
    syntaxes = _memory_syntax_operands(str(row.get("ins") or ""))
    if len(syntaxes) != 1:
        if syntaxes:
            row["_memory_syntax_ambiguous"] = [item for _, item in syntaxes]
        return 0
    operand_index, syntax = syntaxes[0]
    row["_memory_syntax"] = syntax
    row["_memory_syntax_operand_index"] = operand_index
    changed = 0
    for bucket_name in ("inputs", "loads", "stores"):
        for mem in row.get(bucket_name) or []:
            if not isinstance(mem, dict):
                continue
            if bucket_name == "inputs" and mem.get("kind") not in {"mem", "memory", None}:
                continue
            mem.setdefault("segment", syntax.get("segment"))
            mem.setdefault("offset", syntax.get("offset"))
            if syntax.get("base_reg") is not None:
                mem.setdefault("base", syntax.get("base_reg"))
                mem.setdefault("base_reg", syntax.get("base_reg"))
            if syntax.get("index") is not None:
                mem.setdefault("index", syntax.get("index"))
                mem.setdefault("scale", syntax.get("scale", 1))
            mem["syntax_correlated"] = True
            mem["syntax_proof"] = "ASSEMBLY_OPERAND_STRUCTURAL"
            mem["syntax_operand_index"] = operand_index
            changed += 1
    return changed

def detect_semantic_start_index(path: Path) -> int:
    with path.open("rb") as stream:
        for line in stream:
            if not line.strip():
                continue
            m = re.match(rb'^\{"idx":(\d+)', line)
            if m:
                return int(m.group(1))
            try:
                return int(json.loads(line).get("idx", 0))
            except Exception:
                break
    return 0


def frame_rows(
    path: Path,
    target_frames: set[int],
    frames: dict[int, V7Frame],
    owner_spans: list[tuple[int, int, int, int]],
    skip_ranges: dict[int, list[tuple[int, int]]],
    line_index_base: int,
    compact: bool = True,
) -> tuple[dict[int, list[dict]], Counter]:
    """Range-read only selected/non-duplicate rows; owner is thread-aware."""
    stats = Counter()
    # A live/open control frame has no end index.  Never turn that into an
    # effectively infinite sed range: clamp it to the actual JSONL line count.
    try:
        line_count = int(subprocess.check_output(["wc", "-l", str(path)], text=True).split()[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        line_count = 0
    max_idx = line_index_base + line_count - 1 if line_count else (1 << 62)
    ranges = [(f.start_idx, min(f.end_idx or max_idx, max_idx), f.tid, f.frame_id) for fid, f in frames.items() if fid in target_frames]
    if not ranges:
        return defaultdict(list), stats

    # Keep only semantic ranges that belong to selected frames and are not duplicate repeat occurrences.
    kept: list[tuple[int, int]] = []
    for start, end, _tid, frame_id in ranges:
        cursor = start
        for skip_start, skip_end in skip_ranges.get(frame_id, []):
            if skip_end < cursor or skip_start > end:
                continue
            if cursor < skip_start:
                kept.append((cursor, min(skip_start - 1, end)))
            stats[f"frame_{frame_id}_repeat_rows_skipped"] += max(0, min(skip_end, end) - max(skip_start, start) + 1)
            cursor = max(cursor, skip_end + 1)
        if cursor <= end:
            kept.append((cursor, end))

    kept.sort()
    merged: list[list[int]] = []
    for start, end in kept:
        if not merged or start > merged[-1][1] + 1:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)

    # sed is dramatically cheaper than parsing a 1.5G prefix in Python.
    addresses = ";".join(
        f"{max(1, start + 1 - line_index_base)},{max(1, end + 1 - line_index_base)}p"
        for start, end in merged
    )
    result: dict[int, list[dict]] = defaultdict(list)
    if not addresses:
        return result, stats

    # Owner lookup keyed by tid; spans are few (control-event scale), so bisect is cheap.
    spans_by_tid: dict[int, list[tuple[int, int, int]]] = defaultdict(list)
    for start, end, tid, owner in owner_spans:
        spans_by_tid[tid].append((start, end, owner))
    starts_by_tid = {tid: [a for a, _, _ in spans] for tid, spans in spans_by_tid.items()}
    selected_ranges_by_tid = defaultdict(list)
    for start, end, tid, frame_id in ranges:
        if frame_id in target_frames:
            selected_ranges_by_tid[tid].append((start, end, frame_id))

    # Accept both compact and pretty-printed JSONL; the semantic producer uses
    # spaces after separators in its default output.
    prefix = re.compile(rb'^\{\s*"idx"\s*:\s*(\d+)\s*,\s*"tid"\s*:\s*(\d+)\s*,')
    proc = subprocess.Popen(["sed", "-n", addresses, str(path)], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    for line in proc.stdout:
        match = prefix.match(line)
        if not match:
            continue
        idx, tid = int(match.group(1)), int(match.group(2))
        stats["rows_seen_from_sed"] += 1
        spans = spans_by_tid.get(tid, [])
        owner = None
        if spans:
            pos = bisect.bisect_right(starts_by_tid[tid], idx) - 1
            if pos >= 0:
                a, b, o = spans[pos]
                if a <= idx <= b:
                    owner = o
        if owner in target_frames and not in_ranges(idx, skip_ranges.get(owner, [])):
            row = json.loads(line)
            result[owner].append(compact_semantic_row(row) if compact else row)
            stats[f"frame_{owner}_rows_lowered"] += 1
        elif owner not in target_frames:
            # Semantic event files may be a contiguous slice whose producer did
            # not preserve the control owner for gaps.  The selected control
            # frame range is authoritative for this fallback; no values are
            # inferred and nested ownership remains preferred above.
            for start, end, frame_id in selected_ranges_by_tid.get(tid, []):
                if start <= idx <= end and not in_ranges(idx, skip_ranges.get(frame_id, [])):
                    row = json.loads(line)
                    result[frame_id].append(compact_semantic_row(row) if compact else row)
                    stats[f"frame_{frame_id}_rows_lowered"] += 1
                    break
    if proc.wait() != 0:
        raise RuntimeError("failed to range-read semantic_events.jsonl")

    # Observed count is derived from owner spans, not from lowered rows.
    for start, end, tid, owner in owner_spans:
        if owner in target_frames:
            stats[f"frame_{owner}_observed_rows"] += end - start + 1
    return result, stats


# ---------------------------------------------------------------------------
# V23 macro catalog
# ---------------------------------------------------------------------------

GROUP_KIND = {
    "affine_mba_add32": "AFFINE_MBA_ADD32",
    "demorgan_xnor64": "XNOR64",
    "affine64": "AFFINE64",
    "frame_addr": "RSP_DERIVED_VALUE",
    "small_dword_domain": "SMALL_DWORD_DOMAIN",
    "obf_frame_ptr": "OBF_FRAME_PTR",
    "bit_test_to_bool": "BIT_TEST_BOOL",
    "bitselect64": "BITSELECT64",
    "sparse_predicate_extract": "PREDICATE_EXTRACT",
    "sparse_predicate_cross_product": "SPARSE_CROSS_PRODUCT",
    "modular_constant_materializer32": "MOD_CONST32",
    "rotate_materialize_complement64": "ROTATE_MATERIALIZE_COMPLEMENT64",
    "modconst_rsp_derivation": "MODCONST_RSP",
    "modular_constant_materializer64": "MOD_CONST64",
    "complementary_modconst64_pair": "MOD64_COMPLEMENT_PAIR",
    "encoded64_bitselect_bias": "ENCODED64_BITSELECT_BIAS",
    "sparse_predicate_address_gate": "ADDRESS_GATE",
    "demorgan_rotate64": "DEMORGAN_ROTATE64",
    "boolean_xor": "BOOLEAN_XOR",
    "contradictory_sign_zero": "CONTRADICTORY_SIGN_ZERO",
    "bool_scale_mask": "BOOL_SCALE_MASK",
    "small_byte_domain": "SMALL_BYTE_DOMAIN",
    "packed_field_extract": "PACKED_FIELD_EXTRACT",
    "indirect_target_mba": "INDIRECT_TARGET_MBA",
}

COLLAPSIBLE_GROUPS = {
    # Value semantics and relevant side effects/live-outs are representable in V7.
    "affine_mba_add32", "demorgan_xnor64", "affine64", "frame_addr",
    "bit_test_to_bool", "bitselect64",
    "sparse_predicate_extract", "sparse_predicate_cross_product",
    "modular_constant_materializer32", "rotate_materialize_complement64",
    "modconst_rsp_derivation", "modular_constant_materializer64",
    "demorgan_rotate64", "boolean_xor", "contradictory_sign_zero",
    "bool_scale_mask",
    # SMALL_* / PACKED_FIELD remain domain annotations until their flag/live-out
    # contracts are explicitly represented; they still appear in MacroIR catalog.
}


def _detail_start(group: str, d: dict[str, Any]) -> int | None:
    priority = {
        "demorgan_rotate64": ("copy_rip", "second_shift_rip"),
        "modular_constant_materializer64": ("mov_rip", "rip"),
        "modconst_rsp_derivation": ("imul_rip",),
        "complementary_modconst64_pair": ("first_rip",),
        "sparse_predicate_address_gate": ("cross_rip",),
        "indirect_target_mba": ("simplify_start", "start"),
        "contradictory_sign_zero": ("and_rip", "test_rip"),
    }
    keys = priority.get(group, ()) + ("start", "rip", "mov_rip", "imul_rip", "first_rip", "cross_rip", "test_rip")
    for key in keys:
        value = d.get(key)
        if isinstance(value, int):
            return value
    return None


def _detail_end(group: str, d: dict[str, Any]) -> int | None:
    for key in (("simplify_end", "end") if group == "indirect_target_mba" else ("end",)):
        value = d.get(key)
        if isinstance(value, int):
            return value
    return None


def _macro_regs(group: str, d: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    def regs(*keys: str) -> tuple[str, ...]:
        out = []
        for key in keys:
            value = d.get(key)
            if isinstance(value, str) and value:
                r = canonical_reg(value)
                if r not in out:
                    out.append(r)
        return tuple(out)

    if group == "affine_mba_add32": return regs("x_parent"), regs("dst_parent")
    if group == "demorgan_xnor64": return regs("a_parent", "b_parent"), regs("out_parent")
    if group == "affine64":
        inputs = list(regs("src_parent"))
        bias = str(d.get("bias_operand") or "").strip().lower()
        if re.fullmatch(r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:8|9|1[0-5]))", bias):
            b = canonical_reg(bias)
            if b not in inputs: inputs.append(b)
        return tuple(inputs), regs("dst_parent")
    if group == "frame_addr": return tuple(dict.fromkeys(("rsp",) + regs("index_parent"))), regs("dst_parent")
    if group == "small_dword_domain": return regs("parent"), regs("parent")
    if group == "obf_frame_ptr": return regs("base_parent", "complement_parent"), regs("sum_parent")
    if group == "bit_test_to_bool": return regs("source_parent"), regs("output_parent")
    if group == "bitselect64": return regs("mask_parent", "one_parent", "zero_parent"), regs("out_parent", "mask_parent")
    if group == "sparse_predicate_extract": return regs("source_parent"), regs("out_parent")
    if group == "sparse_predicate_cross_product": return regs("dst_parent", "rhs_parent"), regs("dst_parent")
    if group == "modular_constant_materializer32": return regs("seed_parent"), regs("dst_parent")
    if group == "rotate_materialize_complement64": return regs("dst_parent"), regs("dst_parent")
    if group == "modconst_rsp_derivation": return tuple(dict.fromkeys(("rsp",) + regs("seed_parent", "index_parent"))), regs("result_parent")
    if group == "modular_constant_materializer64": return regs("seed_parent"), regs("dst_parent")
    if group == "encoded64_bitselect_bias": return regs("seed_parent", "a_parent", "b_parent"), regs("out_parent")
    if group == "demorgan_rotate64": return regs("dst_parent"), regs("dst_parent")
    if group == "boolean_xor":
        x = d.get("copy_src_parent") or d.get("dst_parent")
        return tuple(canonical_reg(x) for x in (x, d.get("src_parent")) if x), regs("dst_parent", "src_parent", "tmp_parent")
    if group == "contradictory_sign_zero": return regs("src_parent", "bool_parent"), regs("sign_parent")
    if group == "bool_scale_mask": return regs("source_parent"), regs("dst_parent")
    if group == "small_byte_domain":
        r = canonical_reg(d.get("reg8", "")); return ((r,) if r else ()), ((r,) if r else ())
    if group == "packed_field_extract": return regs("source_parent"), regs("dest_parent")
    return (), ()


def _macro_proof(group: str, d: dict[str, Any]) -> str:
    text = " ".join(str(d.get(k, "")) for k in ("proof", "relation", "relation_proof")).lower()
    verification = d.get("verification") or {}
    if any(word in text for word in ("architectural", "algebraic", "structural_proof", "exact_macro")):
        return "ALGEBRAIC_PROVEN"
    if verification.get("ok") is True and any(word in str(verification.get("mode", "")).lower() for word in ("algebraic", "exact")):
        return "ALGEBRAIC_PROVEN"
    if group in {
        "affine_mba_add32", "demorgan_xnor64", "affine64", "frame_addr",
        "bit_test_to_bool", "bitselect64", "sparse_predicate_extract",
        "sparse_predicate_cross_product", "rotate_materialize_complement64",
        "demorgan_rotate64", "contradictory_sign_zero", "small_byte_domain",
        "packed_field_extract",
    }:
        return "ALGEBRAIC_PROVEN"
    if group == "boolean_xor" and not d.get("requires_bool_domain"):
        return "ALGEBRAIC_PROVEN"
    if group == "obf_frame_ptr" and d.get("relation_proof") == "structural_proof":
        return "ALGEBRAIC_PROVEN"
    return "TRACE_CORROBORATED"


def macro_specs_from_groups(groups: dict[str, Any]) -> list[MacroSpec]:
    specs: list[MacroSpec] = []
    for group, payload in groups.items():
        if group in {"classification", "verification_summary", "policy", "physical_patches"} or not isinstance(payload, dict):
            continue
        details = payload.get("details") or []
        if not isinstance(details, list):
            continue
        for d in details:
            if not isinstance(d, dict):
                continue
            start = _detail_start(group, d)
            if start is None:
                continue
            end = _detail_end(group, d)
            ins, outs = _macro_regs(group, d)
            proof = _macro_proof(group, d)
            collapsible = group in COLLAPSIBLE_GROUPS
            if group == "obf_frame_ptr" and d.get("relation_proof") not in {"structural_proof", "all_observed_hits", "sample_verified"}:
                collapsible = False
            if group == "affine64" and "[" in str(d.get("bias_operand") or ""):
                # A memory bias is a real dependency; keep the macro as an annotation
                # until that MemorySSA operand is wired into the MacroIR occurrence.
                collapsible = False
            if group == "boolean_xor" and d.get("requires_bool_domain") and proof == "TRACE_CORROBORATED":
                # Safe on the observed path, but do not claim universal boolean domain.
                collapsible = True
            specs.append(MacroSpec(
                group=group,
                kind=GROUP_KIND.get(group, group.upper()),
                start_rip=start,
                end_rip=end,
                proof=proof,
                expression=str(d.get("expression") or d.get("target_expr") or GROUP_KIND.get(group, group)),
                input_regs=ins,
                output_regs=outs,
                collapsible=collapsible,
                details=d,
            ))
    # Prefer composed/longer macros first when several begin at the same RIP.
    specs.sort(key=lambda s: (s.start_rip, -PROOF_RANK.get(s.proof, 0), s.group))
    return specs


def build_v23_macro_catalog(
    trace64: Path,
    cache_path: Path,
    facts: FactDB,
    verify_samples: int = 16,
    rebuild: bool = False,
) -> tuple[list[MacroSpec], dict[str, Any]]:
    def trace_identity(path: Path) -> dict[str, Any]:
        st = path.stat()
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            digest.update(stream.read(1024 * 1024))
            if st.st_size > 1024 * 1024:
                stream.seek(max(0, st.st_size - 1024 * 1024))
                digest.update(stream.read(1024 * 1024))
        return {"path": str(path.resolve()), "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                "edge_sha256": digest.hexdigest()}

    identity = trace_identity(trace64) if trace64.exists() else {}
    if cache_path.exists() and not rebuild:
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            cached_identity = (data.get("catalog_identity") or {}).get("trace")
            if cached_identity == identity:
                specs = [MacroSpec(**item) for item in data.get("specs", [])]
                summary = dict(data.get("summary", {}))
                summary.update({"cache": "hit", "catalog_identity": identity})
                print("[V18 MACRO CATALOG] " + json.dumps(summary, sort_keys=True), flush=True)
                return specs, summary
            print("[V18 MACRO CATALOG] " + json.dumps({
                "cache": "incompatible", "mismatch_reason": "trace_identity_mismatch",
                "cached_trace": cached_identity, "current_trace": identity}, sort_keys=True), flush=True)
        except (OSError, ValueError, TypeError) as exc:
            print(f"[V18 MACRO CATALOG] cache rejected: invalid_catalog:{exc}", flush=True)
    if v23 is None:
        raise RuntimeError("V23 module is unavailable; provide an existing --macro-cache or place apply_pe_patches_v23.py beside the reducer")
    if not trace64.exists():
        raise RuntimeError(f"Trace64 not found for macro discovery: {trace64}")

    t0 = time.perf_counter()
    jk = v23.JumpKnowledge([], {})  # one Trace64 pass; target-only macro can still use StepsKnowledge.unique_successor
    sk = v23.load_steps(trace64, jk, max_samples_per_rip=max(16, verify_samples))
    facts.ingest_v22_index(sk.const_facts)
    groups = v23.discover_semantic_macros_v17(sk, verify_samples)

    # Families that historically lived outside the v17 aggregate.
    groups["demorgan_rotate64"] = {"detections": 0, "details": []}
    try:
        det = v23.discover_demorgan_rotate64(sk)
        groups["demorgan_rotate64"] = {"detections": len(det), "details": [asdict(x) for x in det]}
    except Exception as exc:
        groups["demorgan_rotate64"]["error"] = str(exc)

    try:
        det, rejected, syntactic = v23.discover_boolean_xor_networks(None, bytearray(), sk)
        groups["boolean_xor"] = {"detections": len(det), "syntactic_candidates": syntactic, "rejected": rejected, "details": [asdict(x) for x in det]}
    except Exception as exc:
        groups["boolean_xor"] = {"detections": 0, "details": [], "error": str(exc)}

    extras = [
        ("contradictory_sign_zero", v23.discover_contradictory_sign_zero),
        ("bool_scale_mask", v23.discover_bool_scale_redundant_masks),
        ("small_byte_domain", v23.discover_small_byte_domains),
        ("packed_field_extract", v23.discover_packed_field_extracts),
    ]
    for name, fn in extras:
        try:
            det = fn(sk)
            groups[name] = {"detections": len(det), "details": [asdict(x) for x in det]}
        except Exception as exc:
            groups[name] = {"detections": 0, "details": [], "error": str(exc)}

    try:
        det = v23.discover_indirect_target_mba(sk, jk)
        groups["indirect_target_mba"] = {"detections": len(det), "details": [asdict(x) for x in det]}
    except Exception as exc:
        groups["indirect_target_mba"] = {"detections": 0, "details": [], "error": str(exc)}

    specs = macro_specs_from_groups(groups)
    summary = {
        "elapsed_seconds": time.perf_counter() - t0,
        "specs": len(specs),
        "collapsible_specs": sum(s.collapsible for s in specs),
        "groups": {name: payload.get("detections", 0) for name, payload in groups.items() if isinstance(payload, dict) and "detections" in payload},
        "v23_memssa_stats": dict(getattr(sk, "memssa_stats", {}) or {}),
        "v22_const_facts": len(getattr(getattr(sk, "const_facts", None), "facts", {}) or {}),
        "cache": "rebuilt",
        "catalog_identity": identity,
    }
    if not specs:
        summary["mismatch_reason"] = "v23_discovery_returned_no_compatible_specs"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"summary": summary, "specs": [asdict(s) for s in specs],
                                      "groups": groups, "catalog_identity": {"trace": identity}}, indent=2), encoding="utf-8")
    print("[V18 MACRO CATALOG] " + json.dumps(summary, sort_keys=True), flush=True)
    return specs, summary


# ---------------------------------------------------------------------------
# IR, cancellation and MemorySSA
# ---------------------------------------------------------------------------

class SemanticIR:
    def __init__(self, allow_trace_fold: bool = False):
        self.nodes: dict[int, SemNode] = {}
        self.roots: set[int] = set()
        self._next = 1
        self._const_cache: dict[tuple[int, int, str], int] = {}
        self._input_cache: dict[tuple[int, str, str, int | None], int] = {}
        # Logical-value interning deliberately ignores physical materialization
        # metadata.  Locations remain on the first node for audit/provenance,
        # while the graph identity is the normalized value expression.
        self._value_cache: dict[tuple[Any, ...], int] = {}
        self.allow_trace_fold = allow_trace_fold
        self.cancellations: list[CancellationEvent] = []
        self.memory_defs: list[MemoryDef] = []
        self.macro_hits: Counter = Counter()
        self.macro_raw_rows_collapsed: Counter = Counter()
        self.all_input_nodes: set[int] = set()
        # V7 performance cache. SemanticIR is append-only during lowering and
        # all leaf/sensitivity queries happen after lowering has completed.
        # Cache descendant leaf sets per node so decision recovery, sensitivity
        # and provenance do not repeatedly walk the same overlapping DAG.
        # Use integer bitsets rather than frozenset-per-node: the frame-3 DAG
        # has many shared leaves, and materializing a Python set for every node
        # would trade the CPU regression for a large memory regression.
        self._leaf_bits_cache: dict[int, int] = {}
        self._leaf_cache_keep: set[int] | None = None
        self._leaf_bit_by_node: dict[int, int] = {}
        self._leaf_node_by_bit: list[int] = []
        self._leaf_cache_hits = 0
        self._leaf_cache_misses = 0
        # V9 structural frame-owner metadata.  These are navigation/semantic
        # annotations derived from exact observed prologue shapes, not call frames.
        self.stack_frame_regions: list[dict[str, Any]] = []
        self.stack_frame_signatures: list[dict[str, Any]] = []
        # Results of the post-lowering semantic recovery pipeline.  This is
        # deliberately a report surface; unsupported rewrites stay annotated.
        self.recovery_metadata: dict[str, Any] = {}
        # Lowering supplies the compact source slice for audit-only diagnostics.
        self.source_rows: list[dict[str, Any]] = []
        self.rewrite_epoch = 0
        self._users_index: dict[int, set[int]] | None = None
        self._semantic_key_cache: dict[int, tuple[Any, ...]] = {}  # compatibility; V16 semantic keys are local/uncached
        self.rewrite_stats: Counter = Counter()
        self._rewrite_transaction_depth = 0
        self._rewrite_transaction_reason = ""
        self._graph_dirty = False

    def add(self, op: str, width: int, args: Iterable[int] = (), **kwargs) -> int:
        ident = self._next
        self._next += 1
        for field_name in ("origin_rips", "origin_indices"):
            if field_name in kwargs:
                kwargs[field_name] = _bounded_provenance(kwargs[field_name])
        value_kind = kwargs.pop("value_kind", None)
        if value_kind is None:
            value_kind = "ADDRESS" if op in {"ADDR_FRAME", "FRAME_BOUNDARY_ADDR", "PTR_ADD"} else "INTEGER"
            if op in {"SETCC", "BOOL", "BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE", "JCC", "SELECT"} and width == 1:
                value_kind = "BOOL"
            if op in {"FLAGS", "FLAGS_BITTEST", "FLAGS_LOGIC", "FLAGS_SHIFT", "UNKNOWN_FLAGS", "SAVE_FLAGS", "RESTORE_FLAGS"}:
                value_kind = "FLAGS"
        self.nodes[ident] = SemNode(ident, op, width, tuple(args), value_kind=value_kind, **kwargs)
        if op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS"}:
            self.all_input_nodes.add(ident)
        self._users_index = None
        return ident

    @staticmethod
    def _freeze_semantic_payload(value: Any) -> Any:
        """Freeze only *local semantic payload*; never recurse through child expressions."""
        if isinstance(value, MemoryIdentity):
            return ("MemoryIdentity", value.kind, value.frame, value.slot,
                    value.version, value.address, value.writer_idx, value.writer_rip)
        if isinstance(value, dict):
            return tuple(sorted((str(k), SemanticIR._freeze_semantic_payload(v))
                                for k, v in value.items()))
        if isinstance(value, (list, tuple)):
            return tuple(SemanticIR._freeze_semantic_payload(v) for v in value)
        if isinstance(value, (set, frozenset)):
            return tuple(sorted((SemanticIR._freeze_semantic_payload(v) for v in value), key=repr))
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return repr(value)

    def semantic_payload_key(self, ident: int) -> tuple[Any, ...]:
        """Return metadata that changes the *local* meaning of one node.

        V15 recursively embedded every child's semantic key.  Besides making
        reindexing near-quadratic, that conflated interning with alpha-equivalent
        template matching.  V16 keeps child identity in ``node.args`` and puts
        only family-specific semantic payload here.  Physical provenance/report
        metadata is intentionally excluded.
        """
        node = self.nodes[ident]
        meta = node.metadata
        freeze = self._freeze_semantic_payload
        payload: list[tuple[str, Any]] = []

        if node.memory_identity is not None:
            payload.append(("memory_identity", freeze(node.memory_identity)))

        if node.op == "AFFINE":
            mask = MASK64 if node.width >= 64 else (1 << max(1, node.width)) - 1
            terms = tuple(sorted(
                (int(term["node"]), int(term.get("coefficient", 0)) & mask)
                for term in (meta.get("terms") or [])
                if isinstance(term, dict) and "node" in term
            ))
            payload.extend((
                ("terms", terms),
                ("bias", int(meta.get("bias", 0)) & mask),
                ("trunc_barrier", bool(meta.get("trunc_barrier", False))),
            ))

        if node.op in {"MACRO_MOD_CONST32", "MACRO_MOD_CONST64"} or str(meta.get("group") or "").startswith("modular_constant_materializer"):
            details = meta.get("details") if isinstance(meta.get("details"), dict) else {}
            encoded = details.get("encoded_imm", details.get("encoded_value",
                      meta.get("encoded_imm", meta.get("encoded_value"))))
            payload.extend((
                ("macro_group", meta.get("group")),
                ("macro_kind", meta.get("macro_kind")),
                ("encoded", parse_int(encoded) if encoded is not None else None),
            ))

        # FLAGS with identical value operands can still mean CMP vs TEST.
        if node.op in {"FLAGS", "FLAGS_BITTEST", "FLAGS_LOGIC", "FLAGS_SHIFT", "MACRO_FLAGS"}:
            payload.append(("flags_form", str(node.text or meta.get("mnem") or "").split(None, 1)[0].lower()))

        for key in (
            "source_identity", "snapshot_id", "snapshot_identity",
            "frame_id", "frame_owner", "owner_id", "owner_identity",
            "register", "memory_slot", "loop_id", "base_reg",
            "field_offset", "offset", "segment", "address",
            "selector_polarity", "true_when", "false_when",
             "exclusivity_proof",
            "source_value_kind",
        ):
            if key in meta:
                payload.append((key, freeze(meta[key])))

        # Stateful/external zero-arity nodes are not globally internable unless
        # an explicit logical identity exists.  Keep them distinct rather than
        # manufacturing equality from an empty argument tuple.
        stateful = {
            "MEM_INPUT", "MEMDEF", "UNKNOWN_FLAGS", "UNKNOWN_INPUT",
            "UNRESOLVED", "UNRESOLVED_ADDRESS", "ADDR_FRAME",
            "FRAME_BOUNDARY_ADDR", "LOOP_CARRY", "CALL_RESULT",
        }
        # V17 correctness: control/effect nodes are occurrences, not values.
        # CSE/interning them can merge two physical JCC/JUMP/CALL/RETURN sites
        # that happen to consume the same logical arguments, mixing mnemonic,
        # branch target, actual successor and provenance.  Pure predicates/
        # selectors remain internable; only the effect occurrence is unique.
        effect_nodes = {
            "JCC", "JUMP", "CALL", "RETURN", "STORE_EXT",
            "SAVE_FLAGS", "RESTORE_FLAGS",
        }
        if node.op in effect_nodes:
            payload.append(("effect_instance", ident))
        explicit_identity = bool(payload) or node.memory_identity is not None
        if node.op in stateful and not explicit_identity:
            payload.append(("noninternable_instance", ident))
        return tuple(payload)

    def semantic_key(self, ident: int, _active: frozenset[int] = frozenset(),
                     _memo: dict[int, tuple[Any, ...]] | None = None) -> tuple[Any, ...]:
        """Stable O(1)-depth interning key.

        ``args`` already name canonical logical children.  Recursive graph
        fingerprints belong to template mining (`fingerprint` /
        `_fast_seed_fingerprints`), not the value interner.
        """
        node = self.nodes[ident]
        text = None
        if node.op in {"INPUT", "UNKNOWN_INPUT", "UNRESOLVED", "UNRESOLVED_ADDRESS"}:
            text = node.text
        elif not node.args and node.op not in {"MEM_INPUT", "MEMDEF", "UNKNOWN_FLAGS"}:
            text = node.text or None
        const_value = (int(node.observed_value or 0) if node.op == "CONST" else None)
        return (node.op, node.width, node.value_kind, node.scope, text,
                tuple(node.args), const_value, self.semantic_payload_key(ident))

    def users_index(self) -> dict[int, set[int]]:
        if self._users_index is None:
            users: dict[int, set[int]] = defaultdict(set)
            for user, node in self.nodes.items():
                for arg in node.args:
                    users[arg].add(user)
            self._users_index = users
        return self._users_index

    @contextmanager
    def rewrite_transaction(self, reason: str = "rewrite_transaction", *, verify: bool = False):
        """Defer global reindexing until a whole semantic pass has finished."""
        outer = self._rewrite_transaction_depth == 0
        self._rewrite_transaction_depth += 1
        if outer:
            self._rewrite_transaction_reason = reason
        try:
            yield self
        finally:
            self._rewrite_transaction_depth -= 1
            if outer and self._graph_dirty:
                self._commit_graph_mutation(verify=verify)

    def _prepare_mutation(self, *, invalidate_users: bool = True) -> None:
        """Invalidate interning/analysis caches without rebuilding the graph."""
        # These caches may reference a node that is about to change or die.
        # During a transaction they are intentionally rebuilt only on commit.
        self._value_cache.clear()
        # CONST/INPUT caches are stable across ordinary canonical rewrites.
        # Their accessors validate cached nodes defensively, avoiding thousands
        # of duplicate constants while a transaction is dirty.
        self._leaf_bits_cache.clear()
        self._leaf_cache_keep = None
        if invalidate_users:
            self._users_index = None
        self._semantic_key_cache.clear()
        self._graph_dirty = True

    def _commit_graph_mutation(self, *, verify: bool = False) -> None:
        if not self._graph_dirty:
            return
        self._reindex_semantic_ir()
        self._graph_dirty = False
        self.rewrite_stats["graph_rewrite_commits"] += 1
        if verify:
            self.assert_consistent(_skip_commit=True)

    def rewrite_batch(self, replacements: dict[int, int], *, reason: str = "rewrite") -> int:
        """Apply simultaneous use rewrites using the reverse-use index.

        V15 scanned every SemNode for every replacement.  V16 touches only
        actual users, then performs one global reindex at the surrounding pass
        transaction boundary.
        """
        valid = {old: new for old, new in replacements.items()
                 if old != new and old in self.nodes and new in self.nodes}
        if not valid:
            return 0
        users = self.users_index()
        affected_users = set()
        for old in valid:
            affected_users.update(users.get(old, ()))
        self._prepare_mutation(invalidate_users=False)
        changed_users = 0
        for user in affected_users:
            node = self.nodes.get(user)
            if node is None:
                continue
            old_args = node.args
            new_args = tuple(valid.get(arg, arg) for arg in old_args)
            if new_args != old_args:
                for arg in set(old_args) - set(new_args):
                    users.get(arg, set()).discard(user)
                for arg in set(new_args) - set(old_args):
                    users[arg].add(user)
                node.args = new_args
                changed_users += 1
        self.roots = {valid.get(root, root) for root in self.roots}
        next_epoch = self.rewrite_epoch + 1
        for old, new in valid.items():
            dead = self.nodes[old]
            dead_old_args = dead.args
            for arg in set(dead_old_args):
                users.get(arg, set()).discard(old)
            users[new].add(old)
            dead.metadata["canonical_dead"] = True
            dead.metadata["replaced_by"] = new
            dead.metadata["rewrite_epoch"] = next_epoch
            dead.metadata["rewrite_reason"] = reason
            dead.metadata["tombstone_original"] = {
                "op": dead.op, "args": list(dead.args), "width": dead.width,
            }
            dead.op = "TOMBSTONE"
            dead.args = (new,)
        self.rewrite_epoch = next_epoch
        self.rewrite_stats["graph_rewrite_batches"] += 1
        self.rewrite_stats["graph_rewrites"] += len(valid) + changed_users
        if self._rewrite_transaction_depth == 0:
            # Lazy commit here is safe: callers commonly attach semantic
            # metadata immediately after `_rewrite_node`; the next indexed
            # operation/assert will see that final metadata.
            pass
        return len(valid) + changed_users

    def _invalidate_caches(self) -> None:
        self._prepare_mutation()

    def assert_consistent(self, _skip_commit: bool = False) -> None:
        if self._graph_dirty and not _skip_commit:
            self._commit_graph_mutation(verify=False)
        assert all(arg in self.nodes for node in self.nodes.values() for arg in node.args), "dangling SemIR edge"
        assert all(root in self.nodes for root in self.roots), "dangling SemIR root"
        reachable = self.reachable()
        failures = [
            (nid, self.nodes[nid].op, len(self.nodes[nid].args))
            for nid in reachable
            if self.nodes[nid].op in BINARY_OPS and len(self.nodes[nid].args) != 2
        ]
        if failures:
            self.rewrite_stats["graph_invariant_failures"] += len(failures)
        assert not failures, f"binary operator arity invariant failed: {failures[:8]}"
        for key, ident in self._value_cache.items():
            assert ident in self.nodes and not self.nodes[ident].metadata.get("canonical_dead"), f"stale value cache: {key}"
            assert key == self.semantic_key(ident), f"value-cache key/node mismatch: {key} != {self.semantic_key(ident)}"
        for key, ident in self._const_cache.items():
            node = self.nodes.get(ident)
            assert node is not None and node.op == "CONST" and not node.metadata.get("canonical_dead"), f"stale const cache: {key}"
            assert key == (node.width, int(node.observed_value or 0), node.proof), f"const-cache key mismatch: {key}"
        for key, ident in self._input_cache.items():
            node = self.nodes.get(ident)
            assert node is not None and node.op == "INPUT" and not node.metadata.get("canonical_dead"), f"stale input cache: {key}"
            assert key == (node.width, node.text, node.proof, node.observed_value), f"input-cache key mismatch: {key}"
        # Deep reverse-index equality is intentionally checked only at explicit
        # verification points, never per node rewrite.
        users = self.users_index()
        for child, actual_users in users.items():
            assert all(child in self.nodes[user].args for user in actual_users if user in self.nodes), "stale users index"

    def _replace_all_uses(self, old: int, new: int) -> int:
        return self.rewrite_batch({old: new}, reason="replace_all_uses")

    def replace_uses(self, old: int, new: int, *, reason: str = "replace_uses") -> int:
        return self.rewrite_batch({old: new}, reason=reason)

    def _reindex_semantic_ir(self) -> int:
        """Linear rebuild of interning indexes after a pass-level mutation."""
        self._value_cache.clear()
        self._const_cache.clear()
        self._input_cache.clear()
        collisions = 0
        duplicate_counts: dict[tuple[Any, ...], int] = {}
        duplicate_samples: dict[tuple[Any, ...], list[int]] = {}
        for ident, node in self.nodes.items():
            if node.metadata.get("canonical_dead"):
                continue
            if node.op == "CONST":
                self._const_cache.setdefault((node.width, int(node.observed_value or 0), node.proof), ident)
            elif node.op == "INPUT":
                self._input_cache.setdefault((node.width, node.text, node.proof, node.observed_value), ident)
            elif node.op not in {"CANCEL", "TOMBSTONE", "UMUL_LOW", "UMUL_HIGH"}:
                key = self.semantic_key(ident)
                existing = self._value_cache.get(key)
                if existing is not None and existing != ident:
                    collisions += 1
                    duplicate_counts[key] = duplicate_counts.get(key, 1) + 1
                    sample = duplicate_samples.setdefault(key, [existing])
                    if len(sample) < 8:
                        sample.append(ident)
                else:
                    self._value_cache[key] = ident
        self.rewrite_stats["graph_reindex_count"] += 1
        self.rewrite_stats["graph_cache_collisions"] += collisions
        self.rewrite_stats["graph_cache_duplicate_keys_current"] = len(duplicate_counts)
        self.rewrite_stats["graph_cache_duplicate_nodes_current"] = sum(duplicate_counts.values())
        self.rewrite_stats["graph_cache_duplicate_samples_current"] = list(duplicate_samples.values())[:16]
        self._leaf_bits_cache.clear()
        self._leaf_cache_keep = None
        self._users_index = None
        self._graph_dirty = False
        return collisions

    def _rewrite_node(self, ident: int, replacement: int | None = None, *, op: str | None = None,
                      args: Iterable[int] | None = None, reason: str = "rewrite_node", **updates: Any) -> int:
        """Mutate one node; global reindexing is deferred to a pass transaction."""
        if ident not in self.nodes:
            return 0
        if replacement is not None:
            return self.rewrite_batch({ident: replacement}, reason=reason)
        node = self.nodes[ident]
        proposed_args = tuple(args) if args is not None else node.args
        changed = int(op is not None and node.op != op) + int(proposed_args != node.args)
        changed += sum(1 for key, value in updates.items() if getattr(node, key, None) != value)
        if not changed:
            return 0
        users = self._users_index
        self._prepare_mutation(invalidate_users=False)
        if op is not None:
            node.op = op
        if args is not None and proposed_args != node.args:
            old_args = node.args
            if users is not None:
                for arg in set(old_args) - set(proposed_args):
                    users.get(arg, set()).discard(ident)
                for arg in set(proposed_args) - set(old_args):
                    users[arg].add(ident)
            node.args = proposed_args
        for key, value in updates.items():
            setattr(node, key, value)
        self.rewrite_epoch += 1
        self.rewrite_stats["graph_rewrite_batches"] += 1
        self.rewrite_stats["graph_rewrites"] += changed
        return changed

    def const(self, width: int, value: int, proof: str = "ALGEBRAIC_PROVEN", **kwargs) -> int:
        mask = MASK64 if width >= 64 else (1 << width) - 1
        value &= mask
        key = (width, value, proof)
        cached = self._const_cache.get(key)
        cached_node = self.nodes.get(cached) if cached is not None else None
        if cached_node is None or cached_node.op != "CONST" or cached_node.metadata.get("canonical_dead"):
            cached = self.add("CONST", width, observed_value=value, proof=proof, **kwargs)
            self._const_cache[key] = cached
        return cached

    def input(self, width: int, name: str, proof: str = "TRACE_ONLY", observed_value: int | None = None, **kwargs) -> int:
        key = (width, name, proof, observed_value)
        cached = self._input_cache.get(key)
        cached_node = self.nodes.get(cached) if cached is not None else None
        if cached_node is None or cached_node.op != "INPUT" or cached_node.metadata.get("canonical_dead"):
            cached = self.add("INPUT", width, proof=proof, text=name, observed_value=observed_value, **kwargs)
            self._input_cache[key] = cached
        return cached

    def const_value(self, ident: int) -> int | None:
        node = self.nodes.get(ident)
        # Cancellation markers preserve provenance/sensitivity locality while
        # remaining transparent to algebraic constant folding.
        seen: set[int] = set()
        while node and node.op in {"CANCEL", "PTR_TO_INT", "TOMBSTONE"} and node.args and ident not in seen:
            seen.add(ident)
            ident = node.args[0]
            node = self.nodes.get(ident)
        if node and node.op == "CONST" and proof_allows_const_fold(node.proof, self.allow_trace_fold):
            return node.observed_value
        return None

    def _cancel(self, op: str, args: tuple[int, ...], result: int, reason: str, origin_rip: int | None) -> int:
        base = self.nodes.get(result)
        width = base.width if base else 64
        proof = base.proof if base else "ALGEBRAIC_PROVEN"
        marker = self.add(
            "CANCEL", width, args=(result,), proof=proof,
            origin_rips=((origin_rip,) if origin_rip is not None else ()),
            metadata={"reason": reason, "canceled_input_nodes": list(args), "source_op": op},
            text=f"{op}:{reason}",
        )
        self.cancellations.append(CancellationEvent(op, args, marker, reason, origin_rip))
        return marker

    def make(self, op: str, width: int, args: Iterable[int] = (), **kwargs) -> int:
        args = tuple(args)
        # Keep intentional address arithmetic explicit in the logical graph.
        # x86 permits pointer-shaped values in integer operations, but leaving
        # the ADDRESS node inline makes the operation's semantic domain
        # ambiguous to provenance and template passes.
        if op in {"ADD", "SUB", "MUL", "AND", "OR", "XOR", "SHL", "LSHR", "ASHR", "ROL", "ROR"}:
            converted = []
            for arg in args:
                child = self.nodes.get(arg)
                if child is not None and child.value_kind == "ADDRESS":
                    arg = self.make(
                        "PTR_TO_INT", child.width, (arg,),
                        proof="ALGEBRAIC_PROVEN",
                        value_kind="INTEGER",
                        metadata={"source_value_kind": "ADDRESS"},
                    )
                converted.append(arg)
            args = tuple(converted)
        origin_rips = kwargs.get("origin_rips") or ()
        origin_rip = origin_rips[0] if origin_rips else None
        mask = MASK64 if width >= 64 else (1 << width) - 1

        # V18.1 cheap construction-time canonicalization.  These identities are
        # deliberately applied in make() so they remain available with
        # --recovery-level none; this avoids paying for the recovery pipeline just
        # to remove local bit-vector syntax.  Only exact, width-preserving
        # identities are allowed here.
        if op in {"ZEXT", "SEXT", "TRUNC8", "TRUNC16", "TRUNC32", "TRUNC64"} and len(args) == 1:
            child = self.nodes.get(args[0])
            if child is not None and child.width == width:
                return args[0]

        def _pair(ident: int, opname: str) -> tuple[int, int] | None:
            n = self.nodes.get(ident)
            if n is not None and n.op == opname and len(n.args) == 2:
                return int(n.args[0]), int(n.args[1])
            return None

        def _not_base(ident: int) -> int | None:
            n = self.nodes.get(ident)
            if n is not None and n.op == "NOT" and len(n.args) == 1:
                return int(n.args[0])
            return None

        def _are_complements(left: int, right: int) -> bool:
            return _not_base(left) == right or _not_base(right) == left

        def _mul_const_term(ident: int) -> tuple[int, int] | None:
            pair = _pair(ident, "MUL")
            if pair is None:
                return None
            left, right = pair
            lv, rv = self.const_value(left), self.const_value(right)
            if lv is not None:
                return int(lv) & mask, right
            if rv is not None:
                return int(rv) & mask, left
            return None

        def _complementary_product_shared(left: int, right: int) -> int | None:
            lp, rp = _pair(left, "MUL"), _pair(right, "MUL")
            if lp is None or rp is None:
                return None
            for li in range(2):
                for ri in range(2):
                    if lp[li] == rp[ri] and _are_complements(lp[1-li], rp[1-ri]):
                        return int(lp[li])
            return None

        # SemIR boolean normal form.  Keep this deliberately local and bounded:
        # these identities are width-preserving and do not depend on a trace.
        if op in {"AND", "OR", "XOR"} and len(args) == 2:
            if len(args) == 2:
                a, b = args
                av, bv = self.const_value(a), self.const_value(b)
                if op == "XOR" and ((av == mask) or (bv == mask)):
                    other = b if av == mask else a
                    return self.make("NOT", width, (other,), **kwargs)
                an, bn = self.nodes.get(a), self.nodes.get(b)
                if an and an.op == "NOT" and an.args == (b,):
                    if op == "AND":
                        return self.const(width, 0)
                    if op == "OR":
                        return self.const(width, mask)
                if bn and bn.op == "NOT" and bn.args == (a,):
                    if op == "AND":
                        return self.const(width, 0)
                    if op == "OR":
                        return self.const(width, mask)
                # Absorption: x | (x & y) = x, x & (x | y) = x.
                for outer, inner in ((a, bn), (b, an)):
                    if inner and inner.op == ("AND" if op == "OR" else "OR") and outer in inner.args:
                        return outer

        # V18.1 eager De Morgan/XOR/XNOR forms.  The recovery pass already
        # recognizes these, but recovery=none used to print them verbatim.
        if op == "AND" and len(args) == 2:
            a, b = args

            # (A | B) & ~(A & B) == A ^ B.
            for or_id, not_and_id in ((a, b), (b, a)):
                or_pair = _pair(or_id, "OR")
                inner = _not_base(not_and_id)
                and_pair = _pair(inner, "AND") if inner is not None else None
                if or_pair is not None and and_pair is not None and set(or_pair) == set(and_pair):
                    return self.make("XOR", width, tuple(sorted(or_pair)),
                                     proof="ALGEBRAIC_PROVEN", **{k: v for k, v in kwargs.items() if k != "proof"})

            # ~(A&~B) & ~(~A&B) == XNOR(A,B), while
            # ~(A&B) & ~(~A&~B) == XOR(A,B).
            left_inner, right_inner = _not_base(a), _not_base(b)
            left_pair = _pair(left_inner, "AND") if left_inner is not None else None
            right_pair = _pair(right_inner, "AND") if right_inner is not None else None
            if left_pair is not None and right_pair is not None:
                def _literal_map(pair: tuple[int, int]) -> dict[int, bool] | None:
                    out: dict[int, bool] = {}
                    for literal in pair:
                        base = _not_base(literal)
                        ident, positive = (base, False) if base is not None else (literal, True)
                        if ident in out:
                            return None
                        out[int(ident)] = positive
                    return out
                lm, rm = _literal_map(left_pair), _literal_map(right_pair)
                if lm is not None and rm is not None and set(lm) == set(rm) and len(lm) == 2:
                    if all(lm[k] != rm[k] for k in lm):
                        result_op = "XNOR" if sum(lm.values()) == 1 else "XOR"
                        return self.make(result_op, width, tuple(sorted(lm)),
                                         proof="ALGEBRAIC_PROVEN", **{k: v for k, v in kwargs.items() if k != "proof"})

        # Common mask factoring: (S&A) op (S&B) -> S & (A op B) for
        # OR/XOR.  This is especially useful when B == ~A, where the inner
        # expression immediately becomes all-ones (OR) or all-ones (XOR).
        if op in {"OR", "XOR"} and len(args) == 2:
            lp, rp = _pair(args[0], "AND"), _pair(args[1], "AND")
            if lp is not None and rp is not None:
                shared = next((x for x in lp if x in rp), None)
                if shared is not None:
                    lo = lp[1] if lp[0] == shared else lp[0]
                    ro = rp[1] if rp[0] == shared else rp[0]
                    inner = self.make(op, width, (lo, ro), **kwargs)
                    return self.make("AND", width, (shared, inner), **kwargs)

        # Canonical operand order is a graph property, not an assembly one.
        # This makes ADD(x,y), OR(x,y), XOR(x,y), AND(x,y), and MUL(x,y)
        # alpha-equivalent when their operands are emitted in reverse order.
        if op in BINARY_OPS and len(args) > 2:
            # Preserve every producer operand while retaining a binary DAG.
            # This is grouping, not associative flattening.
            result = self.make(op, width, args[:2], **kwargs)
            for arg in args[2:]:
                result = self.make(op, width, (result, arg), **kwargs)
            return result
        if op in BINARY_OPS and len(args) != 2:
            raise ValueError(f"{op} requires exactly two operands, got {len(args)}")
        if op in {"ADD", "AND", "OR", "XOR", "MUL", "XNOR"} and len(args) == 2:
            args = tuple(sorted(args))

        # MOV/COPY has exactly one value source.  semantic_events can expose
        # bookkeeping/address operands as extra inputs; the architecturally
        # written value is the final value operand selected by the lowerer.
        if op == "COPY" and args:
            return args[-1]
        if op == "NOT" and len(args) == 1:
            a = self.nodes.get(args[0])
            av = self.const_value(args[0])
            if av is not None:
                return self.const(width, (~av) & mask, proof=a.proof if a else "ALGEBRAIC_PROVEN")
            if a and a.op == "NOT" and len(a.args) == 1:
                return self._cancel(op, args, a.args[0], "double-not", origin_rip)
            if a and a.op == "XOR" and len(a.args) == 2:
                return self.add("XNOR", width, args=a.args, proof="ALGEBRAIC_PROVEN",
                                origin_rips=origin_rips, text="exact XNOR", metadata={"canonical": "XNOR"})
            # Keep NOT on leaves where possible.  Besides reducing expression
            # noise, this exposes the same logical value under De Morgan forms.
            if a and a.op in {"AND", "OR"} and len(a.args) == 2:
                children = [self.nodes.get(child) for child in a.args]
                if all(child and child.op == "NOT" and len(child.args) == 1 for child in children):
                    dual = "OR" if a.op == "AND" else "AND"
                    return self.make(dual, width, (children[0].args[0], children[1].args[0]), **kwargs)
            # The obfuscator also emits XNOR as two ORs with complementary
            # constants, often with unrelated instructions between the pieces:
            #   ~( (x | ~k) & (~x | k) ) == ~(x ^ k)
            # Recognize the dependency shape, not instruction adjacency.
            if a and a.op == "AND" and len(a.args) == 2:
                # Expand the exact DeMorgan form used by bit-select networks.
                # This is an identity-preserving normalization, not a trace guess.
                demorgan_terms = []
                # Leave the established complementary-constant XNOR detector
                # below first refusal; it has a more specific semantic view.
                xnor_shape = []
                for child_id in a.args:
                    child = self.nodes.get(child_id)
                    if child and child.op == "OR" and len(child.args) == 2:
                        xnor_shape.append(child.args)
                if len(xnor_shape) == 2:
                    def _xnor_parts(parts):
                        positive = next((x for x in parts if not (self.nodes.get(x) and self.nodes[x].op == "NOT")), None)
                        negative = next((x for x in parts if self.nodes.get(x) and self.nodes[x].op == "NOT"), None)
                        return positive, (negative and self.nodes[negative].args[0])
                    p0, c0 = _xnor_parts(xnor_shape[0])
                    p1, c1 = _xnor_parts(xnor_shape[1])
                    v0, v1 = self.const_value(c0), self.const_value(c1)
                    if not (all(any(self.const_value(x) is not None for x in parts) for parts in xnor_shape) and
                            any(self.nodes.get(x) and self.nodes[x].op == "NOT" for parts in xnor_shape for x in parts)):
                        xnor_shape = []
                if xnor_shape:
                    demorgan_terms = []
                for child_id in a.args:
                    if not demorgan_terms and xnor_shape:
                        break
                    child = self.nodes.get(child_id)
                    if not child or child.op != "OR" or len(child.args) != 2:
                        demorgan_terms = []
                        break
                    complements = [
                        (self.nodes[term_id].args[0] if self.nodes.get(term_id) and self.nodes[term_id].op == "NOT"
                         else self.make("NOT", width, (term_id,), **kwargs))
                        for term_id in child.args
                    ]
                    demorgan_terms.append(self.make("AND", width, tuple(complements), **kwargs))
                if len(demorgan_terms) == 2:
                    return self.make("OR", width, tuple(demorgan_terms), **kwargs)
                def _or_const_pair(ident: int):
                    node = self.nodes.get(ident)
                    if not node or node.op != "OR" or len(node.args) != 2:
                        return None
                    for value_id, const_id in ((node.args[0], node.args[1]), (node.args[1], node.args[0])):
                        value = self.nodes.get(value_id)
                        const = self.const_value(const_id)
                        if value is not None and const is not None:
                            return value_id, const_id, const
                    return None

                left = _or_const_pair(a.args[0])
                right = _or_const_pair(a.args[1])
                if left and right:
                    for value_a, const_a, value_a_value in (left, right):
                        value_b, const_b, value_b_value = right if (value_a, const_a, value_a_value) == left else left
                        value_b_node = self.nodes.get(value_b)
                        if not value_b_node or value_b_node.op != "NOT" or value_b_node.args != (value_a,):
                            continue
                        if (value_a_value ^ value_b_value) == mask:
                            return self.add(
                                "MACRO_XNOR64", width, args=(value_a, const_b),
                                proof="ALGEBRAIC_PROVEN", origin_rips=origin_rips,
                                text="complementary-constant De Morgan XNOR",
                                 metadata={"variant": "complementary-constant"},
                            )
        if op == "XNOR" and len(args) == 2:
            # Keep XNOR as a semantic node, but normalize its bit-vector
            # meaning so later truth-table and complement rewrites can inspect it.
            a, b = args
            av, bv = self.const_value(a), self.const_value(b)
            if av is not None:
                a, b, av, bv = b, a, bv, av
            if bv is not None:
                return self.make("NOT", width, (self.make("XOR", width, (a, self.const(width, bv)), **kwargs),), **kwargs)
        if op == "NEG" and len(args) == 1:
            av = self.const_value(args[0])
            if av is not None:
                return self.const(width, (-av) & mask)

        if len(args) == 2:
            a, b = args
            av, bv = self.const_value(a), self.const_value(b)
            if av is not None and bv is not None:
                shift = bv & (0x3F if width >= 64 else 0x1F)
                table = {
                    "ADD": lambda: (av + bv) & mask,
                    "SUB": lambda: (av - bv) & mask,
                    "MUL": lambda: (av * bv) & mask,
                    "AND": lambda: av & bv,
                    "OR": lambda: av | bv,
                    "XOR": lambda: av ^ bv,
                    "SHL": lambda: (av << shift) & mask,
                    "LSHR": lambda: (av & mask) >> shift,
                    "ROL": lambda: ((av << shift) | (av >> ((width - shift) % width))) & mask if width else av,
                    "ROR": lambda: ((av >> shift) | (av << ((width - shift) % width))) & mask if width else av,
                }
                if op in table:
                    return self.const(width, table[op]())

            # Exact arithmetic complements/partitions used heavily by the
            # obfuscator.  All arithmetic is fixed-width modulo 2^width.
            if op == "ADD":
                if _are_complements(a, b):
                    return self.const(width, mask, proof="ALGEBRAIC_PROVEN")

                shared = _complementary_product_shared(a, b)
                if shared is not None:
                    return self.make("NEG", width, (shared,), proof="ALGEBRAIC_PROVEN",
                                     **{k: v for k, v in kwargs.items() if k != "proof"})

                # c*x + (-c)*y == c*(x-y).  Keeping this local exposes the
                # exact subset identity x-(x&y) == x&~y below.
                lc, rc = _mul_const_term(a), _mul_const_term(b)
                if lc is not None and rc is not None:
                    c1, x1 = lc; c2, x2 = rc
                    if ((c1 + c2) & mask) == 0:
                        delta = self.make("SUB", width, (x1, x2), **kwargs)
                        return self.make("MUL", width, (self.const(width, c1), delta), **kwargs)

                # Bounded three-term reassociation solely to expose
                # C*X + C*~X when one pair is nested under another ADD.
                for top, nested_id in ((a, b), (b, a)):
                    nested = _pair(nested_id, "ADD")
                    if nested is None:
                        continue
                    for pos in (0, 1):
                        shared = _complementary_product_shared(top, nested[pos])
                        if shared is None:
                            continue
                        rest = nested[1-pos]
                        neg_shared = self.make("NEG", width, (shared,), proof="ALGEBRAIC_PROVEN",
                                               **{k: v for k, v in kwargs.items() if k != "proof"})
                        return self.make("ADD", width, (neg_shared, rest), **kwargs)

            if op == "SUB":
                # x - (x & y) == x & ~y.  The same rule naturally turns
                # x - (x & ~y) into x & y through double-NOT elimination.
                bp = _pair(b, "AND")
                if bp is not None and a in bp:
                    other = bp[1] if bp[0] == a else bp[0]
                    return self.make("AND", width, (a, self.make("NOT", width, (other,), **kwargs)), **kwargs)

            # Counts are represented canonically even when the producer did not
            # expose an immediate constant.  For a rotate, nested constant
            # rotates compose modulo the actual SemIR width.
            if op in {"SHL", "LSHR", "ASHR", "ROL", "ROR"} and bv is not None:
                count_width = 64 if width >= 64 else 32
                effective = int(bv) % count_width
                if effective != bv:
                    b = self.const(width, effective)
                    args = (a, b)
            if op in {"SHL", "LSHR"}:
                child = self.nodes.get(a)
                outer_count = self.const_value(args[1])
                if outer_count is not None:
                    count_domain = 64 if width >= 64 else 32
                    outer_eff = int(outer_count) % count_domain
                    if outer_eff == 0:
                        return a
                    if outer_eff >= width:
                        return self.const(width, 0, proof="ALGEBRAIC_PROVEN")
                    if child and child.op == op and len(child.args) == 2:
                        inner_count = self.const_value(child.args[1])
                        if inner_count is not None:
                            inner_eff = int(inner_count) % count_domain
                            if inner_eff == 0:
                                return self.make(op, width, (child.args[0], self.const(width, outer_eff)), **kwargs)
                            total = inner_eff + outer_eff
                            if inner_eff >= width or total >= width:
                                return self.const(width, 0, proof="ALGEBRAIC_PROVEN")
                            return self.make(op, width, (child.args[0], self.const(width, total)), **kwargs)

            if op in {"ROL", "ROR"}:
                child = self.nodes.get(a)
                if child and child.op == op and len(child.args) == 2:
                    inner_count = self.const_value(child.args[1])
                    outer_count = self.const_value(args[1])
                    if inner_count is not None and outer_count is not None:
                        total = (inner_count + outer_count) % max(1, min(64, width))
                        return self.make(op, width, (child.args[0], self.const(width, total)), **kwargs)
                if child and child.op == ("ROR" if op == "ROL" else "ROL") and len(child.args) == 2:
                    inner_count = self.const_value(child.args[1])
                    outer_count = self.const_value(args[1])
                    if inner_count is not None and outer_count is not None:
                        total = (outer_count - inner_count) % max(1, min(64, width))
                        return self.make(op, width, (child.args[0], self.const(width, total)), **kwargs)

            if op in {"ADD", "OR", "XOR"}:
                if av == 0: return b
                if bv == 0: return a
            if op == "XOR":
                # x ^ ~k == ~(x ^ k), preserving the actual machine width.
                for value_id, const_id in ((a, b), (b, a)):
                    cv = self.const_value(const_id)
                    complement_of = self.nodes.get(const_id).metadata.get("complement_of") if self.nodes.get(const_id) else None
                    if cv is not None and complement_of is not None:
                        return self.make("NOT", width, (self.make("XOR", width,
                            (value_id, self.const(width, int(complement_of))), **kwargs),), **kwargs)
            if op == "SUB" and bv == 0: return a
            if op == "MUL":
                if av == 0: return self._cancel(op, args, a, "multiply-by-zero", origin_rip)
                if bv == 0: return self._cancel(op, args, b, "multiply-by-zero", origin_rip)
                if av == 1: return b
                if bv == 1: return a
            if op == "AND":
                if av == 0: return self._cancel(op, args, a, "and-zero", origin_rip)
                if bv == 0: return self._cancel(op, args, b, "and-zero", origin_rip)
                if av == mask: return b
                if bv == mask: return a
            if op == "OR":
                if av == mask: return self._cancel(op, args, a, "or-all-ones", origin_rip)
                if bv == mask: return self._cancel(op, args, b, "or-all-ones", origin_rip)
            if a == b:
                if op in {"XOR", "SUB"}:
                    zero = self.const(width, 0)
                    return self._cancel(op, args, zero, f"{op.lower()}-self", origin_rip)
                if op in {"AND", "OR"}:
                    return a
            # x & ~x = 0 / x | ~x = allones
            an, bn = self.nodes.get(a), self.nodes.get(b)
            complement = (an and an.op == "NOT" and an.args == (b,)) or (bn and bn.op == "NOT" and bn.args == (a,))
            if complement and op == "AND":
                zero = self.const(width, 0)
                return self._cancel(op, args, zero, "and-complement", origin_rip)
            if complement and op == "OR":
                ones = self.const(width, mask)
                return self._cancel(op, args, ones, "or-complement", origin_rip)

            # Low-bit demand rule used by the V2 block002 regression:
            # (~(x << shift)) & ((1<<k)-1) == mask when shift >= k.
            if op == "AND":
                for expr_id, const_id in ((a, b), (b, a)):
                    cv = self.const_value(const_id)
                    expr = self.nodes.get(expr_id)
                    if cv is None or cv < 0 or (cv & (cv + 1)) != 0 or not expr or expr.op != "NOT" or not expr.args:
                        continue
                    inner = self.nodes.get(expr.args[0])
                    if inner and inner.op == "SHL" and len(inner.args) == 2:
                        sh = self.const_value(inner.args[1])
                        k = max(1, cv.bit_length())
                        if sh is not None and sh >= k:
                            return self._cancel(op, args, const_id, "low-bit-demand-eliminates-left-shift", origin_rip)

        # Recognize only the canonical complementary-selector network.  XOR is
        # accepted here because the two terms are proven mutually exclusive by
        # the complementary selector, never merely because it matched in trace.
        if op in {"OR", "XOR"} and len(args) == 2:
            def _unwrap(ident: int) -> int:
                node = self.nodes.get(ident)
                return node.args[0] if node and node.op == "CANCEL" and node.args else ident
            branches = []
            for branch_id in args:
                branch = self.nodes.get(branch_id)
                if not branch or branch.op != "AND" or len(branch.args) != 2:
                    branches = []
                    break
                factors = [_unwrap(x) for x in branch.args]
                pairs = []
                for factor in factors:
                    fn = self.nodes.get(factor)
                    if fn and fn.op == "NOT" and len(fn.args) == 1:
                        pairs.append((fn.args[0], "negative", factors[1] if factors[0] == factor else factors[0]))
                    else:
                        other = factors[1] if factors[0] == factor else factors[0]
                        on = self.nodes.get(other)
                        if on and on.op == "NOT" and len(on.args) == 1:
                            pairs.append((on.args[0], "negative", factor))
                        else:
                            pairs.append((factor, "positive", other))
                # A branch without NOT has two possible selector/payload
                # assignments; the complementary branch disambiguates it.
                if not pairs:
                    branches = []
                    break
                branches.append(pairs)
            if len(branches) == 2:
                matches = [(first, second) for first in branches[0] for second in branches[1]
                           if first[0] == second[0] and {first[1], second[1]} == {"positive", "negative"}]
                if matches:
                    first, second = matches[0]
                    true_value = first[2] if first[1] == "positive" else second[2]
                    false_value = second[2] if first[1] == "positive" else first[2]
                    metadata = dict(kwargs.pop("metadata", {}) or {})
                    metadata.update({
                        "canonical": "BITSELECT",
                        "selector_polarity": "positive_true",
                        "true_when": "P == 1",
                        "false_when": "P == 0",
                    })
                    if op == "XOR":
                        metadata["exclusivity_proof"] = "complementary_selector_terms"
                    return self.make("BITSELECT", width, (first[0], true_value, false_value),
                                     metadata=metadata, **kwargs)

        # Build the candidate first so semantic_key can inspect its complete
        # payload, including macro immediates and external identities.
        candidate_id = self.add(op, width, args=args, **kwargs)
        key = self.semantic_key(candidate_id)
        existing = self._value_cache.get(key)
        if existing is not None:
            del self.nodes[candidate_id]
            self.all_input_nodes.discard(candidate_id)
            self._semantic_key_cache.pop(candidate_id, None)
            self._next -= 1
            node = self.nodes[existing]
            for field_name in ("origin_rips", "origin_indices"):
                values = tuple(kwargs.get(field_name) or ())
                if not values:
                    continue
                old = getattr(node, field_name)
                if not old:
                    setattr(node, field_name, _bounded_provenance(values))
                summary = node.metadata.setdefault(f"provenance_{field_name}_summary", {
                    "count": len(old), "first": old[0] if old else values[0],
                    "last": old[-1] if old else values[-1],
                    "sample": list(old),
                })
                summary["count"] += len(values)
                summary["last"] = values[-1]
                summary["sample"] = list(_bounded_provenance((*summary["sample"], *values)))
            return existing
        self._value_cache[key] = candidate_id
        return candidate_id

    def fingerprint(self, root: int, semantic: bool = False) -> str:
        """Return an alpha-equivalent graph fingerprint for a logical value.

        Physical locations, node IDs, provenance and observed values are not
        part of the fingerprint.  Leaves are numbered by first graph visit;
        commutative order is normalized even for graphs created by older code.
        """
        leaves: dict[int, int] = {}
        active: set[int] = set()

        def visit(ident: int) -> tuple:
            node = self.nodes[ident]
            if ident in active:
                return ("CYCLE",)
            if node.op in {"CONST"}:
                return ("CONST", node.width, node.observed_value & ((1 << node.width) - 1 if node.width < 64 else MASK64))
            if node.op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "UNRESOLVED", "LOOP_CARRY"} or not node.args:
                if ident not in leaves:
                    leaves[ident] = len(leaves)
                return ("LEAF", node.width, leaves[ident])
            active.add(ident)
            op = node.op
            args = tuple(visit(child) for child in node.args)
            active.remove(ident)
            if semantic and op == "CANCEL" and args:
                return args[0]
            if op in {"ADD", "AND", "OR", "XOR", "MUL", "XNOR"}:
                args = tuple(sorted(args, key=repr))
            return (op, node.width, args)

        import hashlib
        payload = repr(visit(root)).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:24]

    def reachable(self) -> set[int]:
        seen: set[int] = set()
        todo = list(self.roots)
        while todo:
            ident = todo.pop()
            if ident in seen or ident not in self.nodes:
                continue
            seen.add(ident)
            todo.extend(a for a in self.nodes[ident].args if a not in seen)
        return seen

    def _leaf_bit(self, ident: int) -> int:
        bit = self._leaf_bit_by_node.get(ident)
        if bit is None:
            bit = len(self._leaf_node_by_bit)
            self._leaf_bit_by_node[ident] = bit
            self._leaf_node_by_bit.append(ident)
        return bit

    def _leaf_bits(self, root: int) -> int:
        cached = self._leaf_bits_cache.get(root)
        if cached is not None:
            self._leaf_cache_hits += 1
            return cached
        self._leaf_cache_misses += 1
        if root not in self.nodes:
            return 0

        # Explicit post-order avoids Python recursion depth limits.  Because the
        # IR is append-only and nodes only depend on earlier values, this is a
        # DAG; LOOP_CARRY is intentionally treated as a leaf/barrier.
        if self._leaf_cache_keep is None:
            fanout = Counter(child for node in self.nodes.values() for child in node.args)
            self._leaf_cache_keep = {nid for nid, count in fanout.items() if count > 1}
            self._leaf_cache_keep.update(self.roots)
        local: dict[int, int] = {}
        stack: list[tuple[int, bool]] = [(root, False)]
        while stack:
            ident, expanded = stack.pop()
            if ident in self._leaf_bits_cache or ident in local:
                continue
            node = self.nodes.get(ident)
            if node is None:
                local[ident] = 0
                continue
            is_leaf = node.op in {
                "INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNRESOLVED",
                "UNKNOWN_FLAGS", "LOOP_CARRY"
            } or not node.args
            if is_leaf:
                local[ident] = (
                    0 if node.op == "CONST" else (1 << self._leaf_bit(ident))
                )
                continue
            if not expanded:
                stack.append((ident, True))
                for child in node.args:
                    if child not in self._leaf_bits_cache and child not in local:
                        stack.append((child, False))
                continue
            bits = 0
            for child in node.args:
                bits |= self._leaf_bits_cache.get(child, local.get(child, 0))
            local[ident] = bits
        for ident, bits in local.items():
            if ident in self._leaf_cache_keep:
                self._leaf_bits_cache[ident] = bits
        return self._leaf_bits_cache.get(root, local.get(root, 0))

    def leaves(self, root: int) -> set[int]:
        """Return semantic leaves reachable from *root*, memoized per node.

        V7 asks the same question from decision recovery, sensitivity and
        provenance.  The original implementation performed a fresh DFS every
        time, becoming near-quadratic on the frame-3 DAG.  Cached integer
        bitsets make shared-subgraph union cheap without retaining thousands of
        duplicated Python frozensets.
        """
        bits = self._leaf_bits(root)
        out: set[int] = set()
        while bits:
            low = bits & -bits
            bit = low.bit_length() - 1
            if bit < len(self._leaf_node_by_bit):
                out.add(self._leaf_node_by_bit[bit])
            bits ^= low
        return out

    def leaf_cache_stats(self) -> dict[str, int]:
        return {
            "entries": len(self._leaf_bits_cache),
            "unique_leaves": len(self._leaf_node_by_bit),
            "hits": self._leaf_cache_hits,
            "misses": self._leaf_cache_misses,
        }

    def graph_invariant_failures(self, reachable_only: bool = True) -> list[dict[str, Any]]:
        ids = self.reachable() if reachable_only else set(self.nodes)
        return [{"node": nid, "op": self.nodes[nid].op, "arg_count": len(self.nodes[nid].args)}
                for nid in sorted(ids) if self.nodes[nid].op in BINARY_OPS and len(self.nodes[nid].args) != 2]


# ---------------------------------------------------------------------------
# Proof-aware semantic recovery
# ---------------------------------------------------------------------------

def _recovery_mask(width: int) -> int:
    return MASK64 if width >= 64 else (1 << max(1, width)) - 1


def _node_location(node: SemNode) -> str | None:
    mi = node.memory_identity
    if mi is None:
        return None
    return repr(mi.base_key())


def _affine_term(ir: SemanticIR, ident: int, width: int,
                 memo: dict[tuple[int, int], tuple[dict[int, int], int, bool] | None] | None = None
                 ) -> tuple[dict[int, int], int, bool] | None:
    """Extract ``sum(coeff * value) + bias`` with DAG memoization.

    The normal form is semantic-equivalent across the canonical AFFINE rewrites
    performed in the same pass, so a pass-local cache is safe and prevents
    repeatedly walking shared subgraphs.
    """
    memo = memo if memo is not None else {}
    key = (ident, width)
    if key in memo:
        return memo[key]
    node = ir.nodes.get(ident)
    if node is None:
        memo[key] = None
        return None
    mask = _recovery_mask(width)
    value = _const_node_value(ir, ident)
    if value is not None:
        result = ({}, value & mask, False)
    elif node.op in {"COPY", "ZEXT", "SEXT"} and node.args:
        result = _affine_term(ir, node.args[-1], width, memo)
    elif node.op == "AFFINE":
        terms = {int(term["node"]): int(term.get("coefficient", 0))
                 for term in node.metadata.get("terms", []) if isinstance(term, dict)}
        result = (terms, int(node.metadata.get("bias", 0)) & mask,
                  bool(node.metadata.get("trunc_barrier")))
    elif node.op in {"TRUNC8", "TRUNC16", "TRUNC32", "TRUNC64"} and node.args:
        result = ({ident: 1}, 0, True)
    elif node.op == "NEG" and len(node.args) == 1:
        part = _affine_term(ir, node.args[0], width, memo)
        if part is None:
            result = None
        else:
            terms, bias, barrier = part
            result = ({k: -v for k, v in terms.items()}, -bias & mask, barrier)
    elif node.op == "NOT" and len(node.args) == 1:
        part = _affine_term(ir, node.args[0], width, memo)
        if part is None:
            result = ({ident: 1}, 0, False)
        else:
            terms, bias, barrier = part
            result = ({k: -v for k, v in terms.items()}, (mask - bias) & mask, barrier)
    elif node.op in {"ADD", "SUB"} and len(node.args) == 2:
        left = _affine_term(ir, node.args[0], width, memo)
        right = _affine_term(ir, node.args[1], width, memo)
        if left is None or right is None:
            result = None
        else:
            lt, lb, lx = left
            rt, rb, rx = right
            sign = 1 if node.op == "ADD" else -1
            terms = dict(lt)
            for term_id, coeff in rt.items():
                terms[term_id] = terms.get(term_id, 0) + sign * coeff
            result = ({k: v for k, v in terms.items() if v},
                      (lb + sign * rb) & mask, lx or rx)
    elif node.op == "MUL" and len(node.args) == 2:
        av, bv = _const_node_value(ir, node.args[0]), _const_node_value(ir, node.args[1])
        if av is not None or bv is not None:
            factor, other = (av, node.args[1]) if av is not None else (bv, node.args[0])
            part = _affine_term(ir, other, width, memo)
            if part is not None:
                terms, bias, barrier = part
                result = ({k: factor * v for k, v in terms.items()},
                          (factor * bias) & mask, barrier)
            else:
                result = None
        else:
            result = ({ident: 1}, 0, False)
    else:
        result = ({ident: 1}, 0, False)
    memo[key] = result
    return result



def _mul_const_other(ir: SemanticIR, ident: int) -> tuple[int, int] | None:
    node = ir.nodes.get(ident)
    if node is None or node.op != "MUL" or len(node.args) != 2:
        return None
    av = _const_node_value(ir, node.args[0])
    bv = _const_node_value(ir, node.args[1])
    if av is not None:
        return int(av), node.args[1]
    if bv is not None:
        return int(bv), node.args[0]
    return None


def _match_encoded_base_plus_offset(ir: SemanticIR, ident: int) -> dict[str, int] | None:
    """Match x*A + ~x*B with A == B+1 (mod 2^w).

    Exact fixed-width identity:
        x*(B+1) + (~x)*B == x - B == x + (-B)

    The word "base" here is structural only.  It does NOT claim PE ImageBase,
    RVA provenance, or any particular runtime object.
    """
    node = ir.nodes.get(ident)
    if node is None or node.op != "ADD" or len(node.args) != 2:
        return None
    width = max(1, min(int(node.width or 64), 64))
    modulus = 1 << width
    mask = modulus - 1
    left = _mul_const_other(ir, node.args[0])
    right = _mul_const_other(ir, node.args[1])
    if left is None or right is None:
        return None

    def orientation(direct, comp):
        direct_coeff, direct_arg = direct
        comp_coeff, comp_arg = comp
        comp_node = ir.nodes.get(comp_arg)
        if comp_node is None or comp_node.op != "NOT" or len(comp_node.args) != 1:
            return None
        base = comp_node.args[0]
        if direct_arg != base:
            return None
        if ((int(direct_coeff) - int(comp_coeff)) & mask) != 1:
            return None
        return {
            "base_node": int(base),
            "direct_multiplier": int(direct_coeff) & mask,
            "complement_multiplier": int(comp_coeff) & mask,
            "offset": (-int(comp_coeff)) & mask,
            "width": width,
        }

    return orientation(left, right) or orientation(right, left)


def _dispatch_base_offset_info(ir: SemanticIR, selector: int) -> dict[str, Any] | None:
    node = ir.nodes.get(selector)
    if node is None or node.op != "AFFINE":
        return None
    if node.metadata.get("canonical") != "ENCODED_BASE_PLUS_OFFSET":
        return None
    terms = node.metadata.get("terms") or []
    if len(terms) != 1 or int(terms[0].get("coefficient", 0)) != 1:
        return None
    base = int(terms[0]["node"])
    width = max(1, min(int(node.width or 64), 64))
    mask = (1 << width) - 1
    offset = int(node.metadata.get("bias", 0)) & mask
    base_node = ir.nodes.get(base)
    base_observed = None if base_node is None or base_node.observed_value is None else int(base_node.observed_value) & mask
    base_is_observed_zero = bool(base_node is not None and base_node.op == "CONST" and int(base_node.observed_value or 0) == 0)
    return {
        "base_node": base,
        "offset": offset,
        "width": width,
        "base_observed": base_observed,
        "base_is_observed_zero": base_is_observed_zero,
        "direct_multiplier": node.metadata.get("direct_multiplier"),
        "complement_multiplier": node.metadata.get("complement_multiplier"),
        "proof": node.metadata.get("identity_proof", "ALGEBRAIC_PROVEN"),
    }


def _canonicalize_affine(ir: SemanticIR, meta: dict[str, Any]) -> None:
    changes = 0
    affine_memo: dict[tuple[int, int], tuple[dict[int, int], int, bool] | None] = {}

    # Match the complementary-multiplier identity before child MUL nodes are
    # themselves converted to AFFINE.  This preserves the exact syntactic
    # evidence A == B+1 needed for the proof/report.
    encoded_matches = []
    for nid, node in list(ir.nodes.items()):
        if node.op == "ADD" and len(node.args) == 2:
            encoded = _match_encoded_base_plus_offset(ir, nid)
            if encoded is not None:
                encoded_matches.append((nid, encoded))
    for nid, encoded in encoded_matches:
        node = ir.nodes.get(nid)
        if node is None or node.op != "ADD":
            continue
        base = int(encoded["base_node"])
        offset = int(encoded["offset"])
        ir._rewrite_node(nid, op="AFFINE", args=(base,), reason="encoded_base_plus_offset")
        node = ir.nodes[nid]
        node.metadata.update({
            "canonical": "ENCODED_BASE_PLUS_OFFSET",
            "terms": [{"node": base, "coefficient": 1}],
            "bias": offset,
            "modulus": 1 << int(encoded["width"]),
            "width_aware": True,
            "trunc_barrier": False,
            "direct_multiplier": int(encoded["direct_multiplier"]),
            "complement_multiplier": int(encoded["complement_multiplier"]),
            "identity_proof": "ALGEBRAIC_PROVEN",
            "semantic_note": "x*A + ~x*B, A=B+1 => x-B; base is structural, not PE ImageBase",
        })
        _record(meta, "dispatch_base_offset_nodes", {
            "node": nid, "base_node": base, "offset": offset,
            "direct_multiplier": int(encoded["direct_multiplier"]),
            "complement_multiplier": int(encoded["complement_multiplier"]),
            "proof": "ALGEBRAIC_PROVEN",
        })
        changes += 1

    for nid, node in list(ir.nodes.items()):
        if node.op not in {"ADD", "SUB", "MUL", "NEG"} or not node.args:
            continue
        result = _affine_term(ir, nid, node.width, affine_memo)
        if result is None:
            continue
        terms, bias, barrier = result
        affine_mask = _recovery_mask(node.width)
        terms = {k: (v & affine_mask) for k, v in terms.items() if (v & affine_mask)}
        if not terms:
            ir._rewrite_node(nid, op="CONST", args=(), observed_value=bias,
                             proof="ALGEBRAIC_PROVEN", reason="affine_constant")
            node = ir.nodes[nid]
            node.metadata.update({"canonical": "AFFINE_CONSTANT", "width_aware": True,
                                  "modulus": 1 << min(max(node.width, 1), 64),
                                  "affine_cancellation": True})
            _record(meta, "affine_nodes", {"node": nid, "kind": "constant_cancellation", "value": bias})
            changes += 1
            continue
        # Keep ordinary ``x + constant`` readable; the canonical AFFINE node is
        # for a genuine scale/fan-in form or a width-barrier composition.
        if len(terms) < 2 and not (len(terms) == 1 and (abs(next(iter(terms.values()), 1)) != 1 or barrier)):
            continue
        pre_affine_op = node.op
        pre_affine_args = tuple(node.args)
        ir._rewrite_node(nid, op="AFFINE", args=tuple(sorted(terms)), reason="affine_normal_form")
        node = ir.nodes[nid]
        node.metadata.update({
            "canonical": "AFFINE",
            "pre_affine_op": pre_affine_op,
            "pre_affine_args": list(pre_affine_args),
            "terms": [{"node": k, "coefficient": v} for k, v in sorted(terms.items())],
            "bias": bias,
            "modulus": 1 << min(max(node.width, 1), 64),
            "width_aware": True,
            "trunc_barrier": barrier,
            "affine_or_factorized": True,
        })
        _record(meta, "affine_nodes", nid)
        changes += 1
    return changes


def _canonicalize_low8(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Remove byte-spill syntax when the operation is a masked XOR."""
    mask8 = ir.const(64, 0xFF)
    changes = 0
    for nid, node in sorted(ir.nodes.items()):
        if node.op != "WRITE_LOW8" or len(node.args) < 2:
            continue
        base, value = node.args[:2]
        value_node = ir.nodes.get(value)
        if not value_node or value_node.op != "XOR" or len(value_node.args) != 2:
            continue
        base_low = next((a for a in value_node.args if ir.nodes.get(a) and ir.nodes[a].op == "TRUNC8" and ir.nodes[a].args == (base,)), None)
        other = next((a for a in value_node.args if a != base_low), None)
        if base_low is None or other is None:
            continue
        other_node = ir.nodes.get(other)
        if other_node and other_node.op == "TRUNC8" and other_node.args:
            source = other_node.args[0]
        else:
            source = other
        masked = ir.make("AND", 64, (source, mask8), proof="ALGEBRAIC_PROVEN")
        ir._rewrite_node(nid, op="XOR", args=(base, masked))
        node = ir.nodes[nid]
        node.metadata.update({"canonical": "LOW8_XOR", "low8_mask": 0xFF,
                              "source_write_low8": True})
        _record(meta, "value_views", {"node": nid, "kind": "LOW8_XOR", "source": source})
        changes += 1
    return changes


def _canonicalize_shifts(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Normalize counts and recognize the bounded two-shift rotate idiom."""
    changes = 0
    for nid, node in sorted(ir.nodes.items()):
        if node.op not in {"SHL", "LSHR", "SHR", "ROL", "ROR"} or len(node.args) < 2:
            continue
        # x86 masks the count by 5/6 bits, independently of the SemIR value width.
        modulus = 64 if node.width >= 64 else 32
        count = _const_node_value(ir, node.args[1])
        if count is not None:
            node.metadata.update({"shift_count_modulo": modulus,
                                  "normalized_shift_count": int(count) % modulus})
        if node.op not in {"OR", "XOR"}:
            continue
    # Recognize (x << k) | (x >> (w-k)) and its inverse.  Only constants and
    # the same source node are accepted, avoiding speculative variable shifts.
    for nid, node in sorted(ir.nodes.items()):
        if node.op not in {"OR", "XOR"} or len(node.args) != 2:
            continue
        parts = [ir.nodes.get(a) for a in node.args]
        if any(not p or p.op not in {"SHL", "LSHR", "SHR"} or len(p.args) != 2 for p in parts):
            continue
        left, right = parts
        if left.args[0] != right.args[0]:
            continue
        a, b = _const_node_value(ir, left.args[1]), _const_node_value(ir, right.args[1])
        if a is None or b is None:
            continue
        width = max(1, min(64, node.width))
        a %= width
        b %= width
        if node.op == "XOR" and (a == 0 or b == 0):
            continue
        if left.op == "SHL" and right.op in {"LSHR", "SHR"} and (a + b) % width == 0:
            ir._rewrite_node(nid, op="ROL", args=(left.args[0], ir.const(node.width, a)))
            node = ir.nodes[nid]
        elif right.op == "SHL" and left.op in {"LSHR", "SHR"} and (a + b) % width == 0:
            ir._rewrite_node(nid, op="ROL", args=(right.args[0], ir.const(node.width, b)))
            node = ir.nodes[nid]
        else:
            continue
        node.metadata.update({"canonical": "ROTATE", "rotate_width": width,
                              "complementary_shift_proof": "same-source-complementary-counts"})
        _record(meta, "rotate_nodes", nid)
        changes += 1
    return changes


def _shift_count_nf(ir: SemanticIR, ident: int, width: int,
                    memo: dict[tuple[int, int], ShiftCountExprNF | None] | None = None
                    ) -> ShiftCountNF | None:
    """Normalize a shift count in the x86 count domain, independently of data affine NF.

    For 64-bit operands counts live in Z/64Z (low 6 bits); for 32-bit operands
    in Z/32Z (low 5 bits).  Representation-only casts that preserve those bits
    are transparent.  The returned compact form is limited to at most one
    symbolic source because that is the rotate idiom needed by the reducer.
    """
    modulus = 64 if width >= 64 else 32
    needed_bits = 6 if modulus == 64 else 5
    memo = memo if memo is not None else {}

    terminal_ops = {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "LOOP_CARRY", "UNRESOLVED"}

    def rec(nid: int) -> ShiftCountExprNF | None:
        key = (nid, modulus)
        if key in memo:
            return memo[key]
        node = ir.nodes.get(nid)
        if node is None:
            memo[key] = None
            return None
        cv = _const_node_value(ir, nid)
        if cv is not None:
            out = ShiftCountExprNF({}, int(cv) % modulus, "ALGEBRAIC_PROVEN", "FULLY_DECOMPOSED")
            memo[key] = out
            return out

        op = node.op
        if op in {"CANCEL", "TOMBSTONE", "COPY"} and node.args:
            out = rec(node.args[-1])
            memo[key] = out
            return out

        if op in {"TRUNC8", "TRUNC16", "TRUNC32", "TRUNC64"} and node.args:
            if node.width >= needed_bits:
                out = rec(node.args[-1])
                memo[key] = out
                return out
            memo[key] = None
            return None

        if op in {"ZEXT", "ZEXT32"} and node.args:
            # Zero extension preserves all low count bits.  Even a narrower
            # source remains an exact symbolic source in the count domain.
            out = rec(node.args[-1])
            memo[key] = out
            return out

        if op == "SEXT" and node.args:
            child = ir.nodes.get(node.args[-1])
            if child is not None and child.width >= needed_bits:
                out = rec(node.args[-1])
                memo[key] = out
                return out
            memo[key] = None
            return None

        if op == "MACRO_MOD_CONST32":
            details = node.metadata.get("details") or {}
            raw_imm = details.get("encoded_imm")
            if raw_imm is None:
                raw_imm = details.get("encoded_value")
            imm = parse_int(raw_imm)
            if imm is None:
                out = ShiftCountExprNF({}, 0, "MACRO_RELATION_PROOF_AMBIGUOUS",
                                       "OPAQUE_PRODUCER_FALLBACK", [], op, nid,
                                       "MOD_CONST32_MISSING_ENCODED_IMMEDIATE")
                memo[key] = out
                return out
            if not node.args:
                out = ShiftCountExprNF({}, 0, "MACRO_RELATION_PROOF_AMBIGUOUS",
                                       "OPAQUE_PRODUCER_FALLBACK", [], op, nid,
                                       "MOD_CONST32_MISSING_SOURCE")
                memo[key] = out
                return out
            inner = rec(node.args[0])
            if inner is None or inner.normalization_status == "OPAQUE_PRODUCER_FALLBACK":
                out = ShiftCountExprNF({}, 0, "MACRO_RELATION_PROOF_AMBIGUOUS",
                                       "OPAQUE_PRODUCER_FALLBACK",
                                       list(inner.provenance) if inner else [], op, nid,
                                       "MOD_CONST32_OPAQUE_SOURCE")
                memo[key] = out
                return out
            factor = int(imm) % modulus
            out = ShiftCountExprNF(
                {source: (factor * coeff) % modulus for source, coeff in inner.terms.items()
                 if (factor * coeff) % modulus},
                (factor * inner.bias) % modulus,
                proof_min(macro_relation_proof(node), inner.relation_proof),
                "FULLY_DECOMPOSED", list(inner.provenance) + [{"node": nid, "op": op,
                    "encoded_imm": int(imm), "factor_modulus": factor}],
            )
            memo[key] = out
            return out

        if op in terminal_ops:
            out = ShiftCountExprNF({nid: 1}, 0, "ALGEBRAIC_PROVEN", "SYMBOLIC_TERMINAL",
                                   [{"node": nid, "op": op, "proof": node.proof}])
            memo[key] = out
            return out

        if op == "AND" and len(node.args) == 2:
            av = _const_node_value(ir, node.args[0])
            bv = _const_node_value(ir, node.args[1])
            if av is not None or bv is not None:
                mask, other = (int(av), node.args[1]) if av is not None else (int(bv), node.args[0])
                # The mask is transparent iff it preserves every bit observed
                # by the x86 count mask.
                if (mask & (modulus - 1)) == modulus - 1:
                    out = rec(other)
                    memo[key] = out
                    return out

        if op in {"NEG", "NOT"} and len(node.args) == 1:
            part = rec(node.args[0])
            if part is None:
                memo[key] = None
                return None
            if op == "NEG":
                out = ShiftCountExprNF({k: (-v) % modulus for k, v in part.terms.items() if (-v) % modulus},
                                       (-part.bias) % modulus, "ALGEBRAIC_PROVEN", part.normalization_status, list(part.provenance))
            else:
                out = ShiftCountExprNF({k: (-v) % modulus for k, v in part.terms.items() if (-v) % modulus},
                                       (-part.bias - 1) % modulus, "ALGEBRAIC_PROVEN", part.normalization_status, list(part.provenance))
            memo[key] = out
            return out

        if op in {"ADD", "SUB"} and len(node.args) == 2:
            left, right = rec(node.args[0]), rec(node.args[1])
            if left is None or right is None:
                memo[key] = None
                return None
            lt, lb = left.terms, left.bias
            rt, rb = right.terms, right.bias
            sign = 1 if op == "ADD" else -1
            terms = dict(lt)
            for source, coeff in rt.items():
                terms[source] = (terms.get(source, 0) + sign * coeff) % modulus
                if terms[source] == 0:
                    del terms[source]
            out = ShiftCountExprNF(terms, (lb + sign * rb) % modulus,
                                   "ALGEBRAIC_PROVEN", "FULLY_DECOMPOSED",
                                   list(left.provenance) + list(right.provenance))
            memo[key] = out
            return out

        if op == "MUL" and len(node.args) == 2:
            av = _const_node_value(ir, node.args[0])
            bv = _const_node_value(ir, node.args[1])
            if av is not None or bv is not None:
                factor, other = (int(av), node.args[1]) if av is not None else (int(bv), node.args[0])
                part = rec(other)
                if part is not None:
                    terms, bias = part.terms, part.bias
                    factor %= modulus
                    out = ShiftCountExprNF({k: (factor * v) % modulus for k, v in terms.items()
                            if (factor * v) % modulus}, (factor * bias) % modulus,
                            "ALGEBRAIC_PROVEN", part.normalization_status, list(part.provenance))
                    memo[key] = out
                    return out

        if op == "AFFINE":
            terms_out: dict[int, int] = {}
            bias = int(node.metadata.get("bias", 0)) % modulus
            raw_terms = node.metadata.get("terms") or []
            for term in raw_terms:
                if not isinstance(term, dict) or "node" not in term:
                    memo[key] = None
                    return None
                coeff = int(term.get("coefficient", 0)) % modulus
                part = rec(int(term["node"]))
                if part is None:
                    memo[key] = None
                    return None
                inner_terms, inner_bias = part.terms, part.bias
                bias = (bias + coeff * inner_bias) % modulus
                for source, inner_coeff in inner_terms.items():
                    terms_out[source] = (terms_out.get(source, 0) + coeff * inner_coeff) % modulus
                    if terms_out[source] == 0:
                        del terms_out[source]
            out = ShiftCountExprNF(terms_out, bias, "ALGEBRAIC_PROVEN", "FULLY_DECOMPOSED")
            memo[key] = out
            return out

        # An unsupported producer is a legitimate symbolic count leaf.  This
        # keeps count algebra independent of data-width affine barriers.
        out = ShiftCountExprNF({}, 0, "UNKNOWN", "OPAQUE_PRODUCER_FALLBACK",
                               [{"node": nid, "op": op, "proof": node.proof}], op, nid,
                               f"UNSUPPORTED_COUNT_PRODUCER_{op}")
        memo[key] = out
        return out

    part = rec(ident)
    if part is None:
        return None
    terms, bias = part.terms, part.bias
    status = part.normalization_status
    if len(terms) > 1:
        status = "FAILURE"
        reason = "MULTI_SOURCE_AFTER_NORMALIZATION"
    else:
        reason = part.reason
    source, coefficient = (next(iter(terms.items())) if terms else (None, 0))
    details = ir.nodes.get(ident).metadata.get("details", {}) if ir.nodes.get(ident) else {}
    encoded = parse_int(details.get("encoded_imm", details.get("encoded_value"))) if isinstance(details, dict) else None
    return ShiftCountNF(source, coefficient % modulus, bias % modulus,
                        part.relation_proof, status, tuple(part.provenance),
                        part.opaque_op, part.opaque_node, reason,
                        tuple(sorted((int(k), int(v) % modulus) for k, v in terms.items() if v % modulus)),
                        ident, ir.nodes[ident].op if ident in ir.nodes else None, modulus,
                        ir.nodes[ident].metadata.get("group") if ident in ir.nodes else None, encoded)


def _logical_data_source_key(ir: SemanticIR, ident: int) -> tuple[Any, ...]:
    """Compare value identity without conflating distinct MemorySSA reads.

    Semantic addressing wrappers created for audit readability are transparent
    only when both wrappers describe the same structural access and wrap the
    exact same underlying MemorySSA/value node.
    """
    node = ir.nodes.get(ident)
    if node is None:
        return ("MISSING", ident)
    if node.op in {"CANCEL", "TOMBSTONE", "COPY", "PTR_TO_INT"} and node.args:
        return _logical_data_source_key(ir, node.args[-1])
    if node.op in {"BASE_OFFSET_LOAD32", "BASE_OFFSET_LOAD64"} and len(node.args) == 1:
        return (
            node.op,
            node.args[0],
            str(node.metadata.get("base_reg") or "").lower(),
            int(node.metadata.get("field_offset", 0)),
        )
    if node.op == "GS_LOAD64" and len(node.args) == 1:
        return ("GS_LOAD64", node.args[0], int(node.metadata.get("offset", 0x18)))
    return ("NODE", ident)


def _same_logical_data_source(ir: SemanticIR, left: int, right: int) -> bool:
    return left == right or _logical_data_source_key(ir, left) == _logical_data_source_key(ir, right)


def _canonicalize_dynamic_rotates(ir: SemanticIR, meta: dict[str, Any]) -> int:
    changes = 0
    stats = meta.setdefault("shift_count_nf_stats", Counter({
        "rotate_candidate_visits": 0, "rotate_unique_candidates": 0,
        "count_nf_fully_decomposed": 0, "count_nf_symbolic_terminal": 0,
        "count_nf_opaque_fallback": 0, "count_nf_failure": 0,
        "dynamic_rotate_rewrites": 0, "rotate_blocked_by_proof": 0,
        "reject_different_count_sources": 0,
        "reject_count_sources_not_canonicalized": 0,
        "reject_count_multi_source": 0, "reject_nf_failure": 0,
        "reject_non_complementary_count_nf": 0,
    }))
    samples = meta.setdefault("shift_count_nf_samples", [])
    diagnostics = meta.setdefault("rotate_diagnostics", [])
    candidates: dict[int, dict[str, Any]] = meta.setdefault("rotate_candidates", {})
    for nid, node in sorted(ir.nodes.items()):
        if node.op != "OR" or len(node.args) != 2:
            continue
        left, right = (ir.nodes.get(x) for x in node.args)
        if not left or not right or left.op not in {"SHL", "LSHR", "SHR"} or right.op not in {"SHL", "LSHR", "SHR"}:
            continue
        stats["rotate_candidate_visits"] += 1
        rec = candidates.setdefault(nid, {"or_node": nid, "visit_count": 0, "reason_history": []})
        rec["visit_count"] += 1
        diagnostic = {"or_node": nid, "or_arg_count": len(node.args),
                      "or_arg_ids": list(node.args),
                      "or_arg_ops": [ir.nodes[x].op if x in ir.nodes else None for x in node.args]}
        if len(left.args) < 2 or len(right.args) < 2:
            stats["reject_source_or_arity"] += 1
            diagnostic["reason"] = "reject_source_or_arity"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        diagnostic.update({
            "left_data_source": left.args[0],
            "right_data_source": right.args[0],
            "left_data_source_key": repr(_logical_data_source_key(ir, left.args[0])),
            "right_data_source_key": repr(_logical_data_source_key(ir, right.args[0])),
            "same_logical_data_source": _same_logical_data_source(ir, left.args[0], right.args[0]),
            "proof_basis": "same logical data source plus independent count-domain normalization",
        })
        if not _same_logical_data_source(ir, left.args[0], right.args[0]):
            stats["reject_different_data_values"] += 1
            diagnostic["reason"] = "reject_different_data_values"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        shl = left if left.op == "SHL" else right if right.op == "SHL" else None
        shr = right if shl is left else left if shl is right else None
        if shl is None or shr is None or shr.op not in {"LSHR", "SHR"}:
            stats["reject_direction"] += 1
            diagnostic.update({"reason": "reject_direction", "shl": None if shl is None else shl.id,
                               "shr": None if shr is None else shr.id})
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        width_modulus = 64 if node.width >= 64 else 32
        memo: dict[tuple[int, int], ShiftCountExprNF | None] = {}
        lc = _shift_count_nf(ir, shl.args[1], node.width, memo)
        rc = _shift_count_nf(ir, shr.args[1], node.width, memo)
        diagnostic.update({"shl_source": shl.args[0], "shl_source_op": ir.nodes[shl.args[0]].op,
                           "lshr_source": shr.args[0], "lshr_source_op": ir.nodes[shr.args[0]].op,
                           "left_count": lc.as_dict() if lc else None, "right_count": rc.as_dict() if rc else None})
        diagnostic["candidate"] = {
            "original_node": nid, "original_op": node.op,
            "proof": node.proof, "macro_group": (lc.macro_group if lc else None),
            "encoded_immediates": [lc.encoded_imm if lc else None, rc.encoded_imm if rc else None],
            "input_nodes": [shl.args[0], shr.args[0]],
            "input_nf": [lc.as_dict() if lc else None, rc.as_dict() if rc else None],
            "input_nf_status": [lc.normalization_status if lc else "FAILURE", rc.normalization_status if rc else "FAILURE"],
            "relation_proof": [lc.relation_proof if lc else None, rc.relation_proof if rc else None],
            "factor_mod64": [lc.coefficient if lc else None, rc.coefficient if rc else None],
            "result_coefficient_bias": [[lc.coefficient, lc.bias] if lc else None, [rc.coefficient, rc.bias] if rc else None],
            "provenance": [list(lc.provenance) if lc else [], list(rc.provenance) if rc else []],
            "proof_basis": "count NF relation proof, not value proof; complementary sum modulo operand width",
        }
        rec.update({"same_logical_data_source": diagnostic["same_logical_data_source"],
                    "left_count": lc.as_dict() if lc else None, "right_count": rc.as_dict() if rc else None})
        rec.update({k: v for k, v in diagnostic.items() if k not in {"reason"}})
        if lc is None or rc is None:
            stats["reject_nf_failure"] += 1
            stats["count_nf_failure"] += int(lc is None) + int(rc is None)
            diagnostic["reason"] = "reject_nf_failure"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            if len(samples) < 32:
                samples.append({"node": nid, "left_count": shl.args[1], "right_count": shr.args[1],
                                "left_nf": lc.as_dict() if lc else None, "right_nf": rc.as_dict() if rc else None, "reason": "NF_FAILURE"})
            continue
        for nf in (lc, rc):
            stats[f"count_nf_{nf.normalization_status.lower()}"] += 1
        if lc.normalization_status == "OPAQUE_PRODUCER_FALLBACK" or rc.normalization_status == "OPAQUE_PRODUCER_FALLBACK":
            stats["reject_count_sources_not_canonicalized"] += 1
            diagnostic["reason"] = "reject_count_sources_not_canonicalized"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        if lc.source != rc.source:
            stats["reject_different_count_sources"] += 1
            diagnostic["reason"] = "reject_different_count_sources"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        if lc.source is None and rc.source is None:
            pass
        if (lc.coefficient + rc.coefficient) % width_modulus != 0 or (lc.bias + rc.bias) % width_modulus != 0:
            stats["reject_non_complementary_count_nf"] += 1
            diagnostic["reason"] = "reject_non_complementary_count_nf"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            if len(samples) < 32:
                samples.append({"node": nid, "left_count": shl.args[1], "right_count": shr.args[1],
                                "left_nf": lc.as_dict(), "right_nf": rc.as_dict(), "reason": "NON_COMPLEMENTARY"})
            continue

        source, coefficient, bias = lc.source, lc.coefficient, lc.bias
        if source is None:
            count = ir.const(node.width, bias)
        else:
            scaled = source if coefficient == 1 else ir.make(
                "MUL", node.width, (ir.const(node.width, coefficient), source), proof="ALGEBRAIC_PROVEN")
            count = scaled if bias == 0 else ir.make(
                "ADD", node.width, (scaled, ir.const(node.width, bias)), proof="ALGEBRAIC_PROVEN")
        relation_proof = proof_min(lc.relation_proof, rc.relation_proof)
        diagnostic["rotate_relation_proof"] = relation_proof
        diagnostic["complementary_modulo"] = True
        rec["rotate_relation_proof"] = relation_proof
        if not proof_allows_semantic_rewrite(relation_proof):
            stats["rotate_blocked_by_proof"] += 1
            diagnostic["reason"] = "ROTATE_BLOCKED_BY_COUNT_MACRO_PROOF"
            rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
            continue
        ir._rewrite_node(nid, op="ROL", args=(shl.args[0], count))
        ir.nodes[nid].metadata.update({
            "canonical": "DYNAMIC_ROTATE",
            "rotate_width": width_modulus,
            "left_count_nf": lc.as_dict(),
            "right_count_nf": rc.as_dict(),
            "affine_complement_proof": "SHIFT_COUNT_NF_SUMS_TO_ZERO_MOD_WIDTH",
        })
        _record(meta, "rotate_nodes", nid)
        stats["dynamic_rotate_rewrites"] += 1
        diagnostic["reason"] = "DYNAMIC_ROTATE_REWRITTEN"
        rec["reason_history"].append(diagnostic["reason"]); rec["final_reason"] = diagnostic["reason"]
        if len(samples) < 32:
            samples.append({"node": nid, "left_count": shl.args[1], "right_count": shr.args[1],
                            "left_nf": lc.as_dict(), "right_nf": rc.as_dict(), "reason": "REWRITTEN"})
        changes += 1
    stats["rotate_unique_candidates"] = len(candidates)
    for rec in candidates.values():
        diagnostics.append(rec)
    meta["rotate_candidates"] = candidates
    return changes

def _canonicalize_post_affine_demorgan_rotates(ir: SemanticIR, meta: dict[str, Any]) -> int:
    """Recover rotate idioms after affine/NOT normalization, with exact proof."""
    changes = 0
    for nid, node in sorted(ir.nodes.items()):
        if node.op != "NOT" or len(node.args) != 1:
            continue
        demorgan = ir.nodes.get(node.args[0])
        if demorgan is None or demorgan.op != "AND" or len(demorgan.args) != 2:
            continue
        parts = [ir.nodes.get(arg) for arg in demorgan.args]
        if any(part is None or part.op != "NOT" or len(part.args) != 1 for part in parts):
            continue
        inner = [ir.nodes[part.args[0]] for part in parts]
        if any(part.op not in {"SHL", "LSHR", "SHR"} or len(part.args) != 2 for part in inner):
            continue
        if not _same_logical_data_source(ir, inner[0].args[0], inner[1].args[0]):
            meta.setdefault("rotate_diagnostics", []).append({
                "node": nid, "kind": "POST_AFFINE_DEMORGAN_ROTATE",
                "reason": "reject_different_data_values",
                "left_source": inner[0].args[0], "right_source": inner[1].args[0],
                "left_key": repr(_logical_data_source_key(ir, inner[0].args[0])),
                "right_key": repr(_logical_data_source_key(ir, inner[1].args[0])),
            })
            continue
        left_count = _shift_count_nf(ir, inner[0].args[1], node.width)
        right_count = _shift_count_nf(ir, inner[1].args[1], node.width)
        width = 64 if node.width >= 64 else 32
        if left_count is None or right_count is None or left_count.source != right_count.source:
            continue
        if (left_count.coefficient + right_count.coefficient) % width or (left_count.bias + right_count.bias) % width:
            continue
        if {inner[0].op, inner[1].op} != {"SHL", "LSHR"} and {inner[0].op, inner[1].op} != {"SHL", "SHR"}:
            continue
        source, coefficient, bias = left_count.source, left_count.coefficient, left_count.bias
        count = ir.const(node.width, bias) if source is None else ir.make(
            "ADD", node.width, (ir.make("MUL", node.width, (ir.const(node.width, coefficient), source), proof="ALGEBRAIC_PROVEN"), ir.const(node.width, bias)),
            proof="ALGEBRAIC_PROVEN")
        ir._rewrite_node(nid, op="ROL", args=(inner[0].args[0], count))
        ir.nodes[nid].metadata.update({"canonical": "POST_AFFINE_DEMORGAN_ROTATE", "rotate_width": width,
                                       "complementary_shift_proof": "affine-counts-sum-to-width"})
        _record(meta, "rotate_nodes", {"node": nid, "kind": "POST_AFFINE_DEMORGAN_ROTATE"})
        changes += 1
    return changes


def _rotate_candidate_chains(ir: SemanticIR, candidates: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    """Report candidate-to-candidate data flow; never compose or promote it."""
    nodes = set(candidates)
    edges = defaultdict(list)
    edge_records = []
    for candidate in nodes:
        rec = candidates[candidate]
        for source_key in (rec.get("left_data_source"), rec.get("right_data_source")):
            if source_key in nodes:
                edges[source_key].append(candidate)
                edge_records.append({"from": source_key, "to": candidate, "basis": "candidate_data_source_node"})
    chains = []
    for start in sorted(nodes):
        if any(start in values for values in edges.values()):
            continue
        chain, current, seen = [start], start, {start}
        while len(edges.get(current, [])) == 1 and edges[current][0] not in seen:
            current = edges[current][0]; seen.add(current); chain.append(current)
        if len(chain) > 1:
            records = [candidates[n] for n in chain]
            factors = [
                int((r.get("left_count") or {}).get("coefficient", 0))
                for r in records
            ]
            net = 1
            for factor in factors:
                net = (net * factor) % 64
            chains.append({"nodes": chain, "member_count": len(chain), "length": len(chain),
                           "edges": [e for e in edge_records if e["from"] in chain and e["to"] in chain],
                           "net_rotate_mod64": net, "potential_identity": net == 1,
                           "potential_rol32": net == 32, "proof": "REPORT_ONLY_DATAFLOW",
                           "proof_basis": "actual candidate-node data-source edges only",
                           "promotion": "REPORT_ONLY"})
    return chains


def _classify_unresolved(ir: SemanticIR, root: int) -> str:
    node = ir.nodes[root]
    text = str(node.text or "").lower()
    if any(x in text for x in ("call", "return", "target")):
        return "call"
    if any(x in text for x in ("jcc", "jump", "branch", "flags")):
        return "control"
    if node.memory_identity or any(x in text for x in ("[", "addr", "ptr", "mem")):
        return "address"
    if any("frame" in str(value).lower() for value in node.metadata.values()):
        return "frame_anchor"
    return "data"


def _low8_dependency_views(ir: SemanticIR, meta: dict[str, Any]) -> list[dict[str, Any]]:
    """Prove when a node depends on an input only through its low 8 bits.

    This is a report/analysis view.  The original full-width value is never
    replaced by an 8-bit value, because expressions such as
    ``~x | 0xFFFFFFFFFFFFFF00`` have fixed high bits that remain observable.
    """
    views: list[dict[str, Any]] = []
    seen: set[tuple[int, int, str]] = set()

    def add_view(node_id: int, source: int, transform: str, proof: str,
                 *, packed_source: int | None = None, byte_index: int | None = None,
                 shift: int | None = None) -> None:
        key = (node_id, source, transform)
        if key in seen:
            return
        seen.add(key)
        item = {
            "kind": "LOW8_DEPENDENCE_PROVEN",
            "node": node_id, "source": source, "transform": transform,
            "proof": proof, "packed_source": packed_source,
            "byte_index": byte_index, "shift": shift,
        }
        ir.nodes[node_id].metadata.setdefault("low8_dependency", []).append({
            k: v for k, v in item.items() if k not in {"kind", "node"}
        })
        if packed_source is not None and byte_index is not None:
            ir.nodes[node_id].metadata["byte_view"] = {
                "source": packed_source, "byte_index": byte_index,
                "shift": shift, "proof": proof, "transform": transform,
            }
            item["kind"] = "BYTE_VIEW"
        views.append(item)

    for nid, node in sorted(ir.nodes.items()):
        source = None
        transform = None
        if node.op == "TRUNC8" and node.args:
            source, transform = node.args[0], "TRUNC8"
        elif node.op == "AND" and len(node.args) == 2:
            for value_id, mask_id in ((node.args[0], node.args[1]), (node.args[1], node.args[0])):
                mask = _const_node_value(ir, mask_id)
                if mask == 0xFF:
                    source, transform = value_id, "AND_0xFF"
                    break
        elif node.op == "OR" and len(node.args) == 2:
            width_mask = _recovery_mask(node.width)
            high_ones = width_mask & ~0xFF
            for value_id, mask_id in ((node.args[0], node.args[1]), (node.args[1], node.args[0])):
                mask = _const_node_value(ir, mask_id)
                value = ir.nodes.get(value_id)
                if mask == high_ones and value is not None and value.op == "NOT" and len(value.args) == 1:
                    source, transform = value.args[0], "LOW8_COMPLEMENT_HIGH_ONES"
                    break
        if source is None:
            continue

        packed_source = None
        byte_index = None
        shift = None
        source_node = ir.nodes.get(source)
        if source_node and source_node.op in {"LSHR", "SHR"} and len(source_node.args) == 2:
            count = _const_node_value(ir, source_node.args[1])
            if count is not None and count % 8 == 0 and 0 <= count <= max(0, source_node.width - 8):
                packed_source = source_node.args[0]
                shift = int(count)
                byte_index = shift // 8
        add_view(
            nid, source, transform, "ALGEBRAIC_PROVEN_LOW8_DEPENDENCE",
            packed_source=packed_source, byte_index=byte_index, shift=shift,
        )

    meta["low8_dependency_views"] = views
    meta["proven_byte_views"] = [x for x in views if x.get("kind") == "BYTE_VIEW"]
    meta["shifted_suffix_views"] = [
        {"node": nid, "source": node.args[0], "shift": _const_node_value(ir, node.args[1]),
         "suffix_bits": max(0, node.width - int(_const_node_value(ir, node.args[1]) or 0)),
         "proof": "ALGEBRAIC_PROVEN_SHIFT_VIEW"}
        for nid, node in sorted(ir.nodes.items())
        if node.op in {"LSHR", "SHR"} and len(node.args) == 2
        and _const_node_value(ir, node.args[1]) is not None
        and int(_const_node_value(ir, node.args[1]) or 0) % 8 == 0
        and 0 < int(_const_node_value(ir, node.args[1]) or 0) < node.width
    ]
    return views


def _byte_fold_groups(ir: SemanticIR) -> list[dict[str, Any]]:
    by_source: dict[int, list[int]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        source = None
        if node.op in {"TRUNC8", "WRITE_LOW8"} and node.args:
            source = node.args[0]
        elif node.op == "AND" and len(node.args) == 2:
            mask_id = next((a for a in node.args if _const_node_value(ir, a) is not None), None)
            if mask_id is not None and _const_node_value(ir, mask_id) == 0xFF:
                source = next((a for a in node.args if a != mask_id), None)
        if source is not None:
            by_source[source].append(nid)
    return [{"kind": "LOW8_VIEW_GROUP", "source": source, "nodes": nodes,
             "count": len(nodes), "structural_only": True,
             "semantic_state_invented": False}
            for source, nodes in sorted(by_source.items()) if len(nodes) >= 2]


def _forward_distances(ir: SemanticIR, start: int, max_depth: int = 24,
                       max_nodes: int = 512) -> dict[int, int]:
    users = ir.users_index()
    distances = {start: 0}
    queue = deque([start])
    while queue and len(distances) < max_nodes:
        current = queue.popleft()
        depth = distances[current]
        if depth >= max_depth:
            continue
        for nxt in users.get(current, ()):
            if nxt not in distances:
                distances[nxt] = depth + 1
                queue.append(nxt)
    return distances


def _serial_byte_state_chain_candidates(ir: SemanticIR, meta: dict[str, Any]) -> list[dict[str, Any]]:
    """Mine serial joins between aligned shifted views of one packed source.

    This remains report-only.  A stage is accepted when two consecutive packed
    views have a common downstream arithmetic/state node and the previous stage
    join reaches the next join.  Exact byte semantics are tracked separately by
    LOW8_DEPENDENCE_PROVEN evidence.
    """
    by_source: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        if node.op not in {"LSHR", "SHR"} or len(node.args) != 2:
            continue
        count = _const_node_value(ir, node.args[1])
        if count is None or count % 8 or count < 8 or count >= node.width:
            continue
        by_source[node.args[0]].append((int(count), nid))

    low8_by_shift: dict[int, list[int]] = defaultdict(list)
    for item in meta.get("proven_byte_views", []):
        source = item.get("source")
        if isinstance(source, int):
            low8_by_shift[source].append(int(item["node"]))

    accepted: list[dict[str, Any]] = []
    arithmetic_join_ops = {
        "ADD", "SUB", "MUL", "XOR", "AND", "OR", "AFFINE", "BITSELECT", "SELECT",
        "WRITE_LOW8", "WRITE_LOW16", "WRITE_LOW32",
    }
    for source, shift_views in sorted(by_source.items()):
        shift_views = sorted(set(shift_views), reverse=True)
        if len(shift_views) < 4:
            continue
        distance_cache = {nid: _forward_distances(ir, nid) for _, nid in shift_views}
        stages = []
        previous_join = None
        for (left_shift, left_id), (right_shift, right_id) in zip(shift_views, shift_views[1:]):
            left_reach = distance_cache[left_id]
            right_reach = distance_cache[right_id]
            common = set(left_reach) & set(right_reach)
            candidates = [
                nid for nid in common
                if nid not in {left_id, right_id}
                and ir.nodes[nid].op in arithmetic_join_ops
            ]
            serial_basis = "LIVE_DAG_REACHABILITY"
            if previous_join is not None:
                prev_reach = _forward_distances(ir, previous_join, max_depth=24, max_nodes=512)
                live_candidates = [nid for nid in candidates if nid in prev_reach]
                if live_candidates:
                    candidates = live_candidates
                else:
                    # AFFINE canonicalization can flatten STATE_i into STATE_i+1
                    # and erase the explicit use edge.  Preserve/consult the
                    # exact pre-affine args recorded before that rewrite.
                    historical = []
                    for candidate in candidates:
                        pre_args = tuple(ir.nodes[candidate].metadata.get("pre_affine_args") or ())
                        if previous_join in pre_args:
                            historical.append(candidate)
                    if historical:
                        candidates = historical
                        serial_basis = "PRE_AFFINE_EXPLICIT_EDGE"
                    else:
                        continue
            if not candidates:
                continue
            join = min(candidates, key=lambda nid: (
                max(left_reach[nid], right_reach[nid]),
                left_reach[nid] + right_reach[nid],
                first_idx(ir.nodes[nid]), nid,
            ))
            stage = {
                "left_shift": left_shift, "left_view": left_id,
                "right_shift": right_shift, "right_view": right_id,
                "join_node": join, "join_op": ir.nodes[join].op,
                "left_distance": left_reach[join],
                "right_distance": right_reach[join],
                "seriality_basis": serial_basis,
                "left_byte_proof_nodes": low8_by_shift.get(left_id, []),
                "right_byte_proof_nodes": low8_by_shift.get(right_id, []),
            }
            stages.append(stage)
            previous_join = join
        if len(stages) < 3:
            continue
        byte_exact = sum(bool(x["left_byte_proof_nodes"] or x["right_byte_proof_nodes"]) for x in stages)
        accepted.append({
            "kind": "SERIAL_PACKED_BYTE_STATE_CHAIN_CANDIDATE",
            "source": source,
            "shift_views": [{"shift": shift, "node": nid} for shift, nid in shift_views],
            "stages": stages,
            "stage_count": len(stages),
            "byte_exact_stage_evidence": byte_exact,
            "shift_view_count": len(shift_views),
            "eligible_adjacent_lane_pairs": max(0, len(shift_views) - 1),
            "detected_stage_count": len(stages),
            "stage_coverage_fraction": (len(stages) / max(1, len(shift_views) - 1)),
            "exact_detected_stage_count": byte_exact,
            "exact_detected_stage_fraction": byte_exact / max(1, len(stages)),
            "all_detected_stages_exact_bytes": byte_exact == len(stages),
            "all_adjacent_pairs_covered": len(stages) == max(0, len(shift_views) - 1),
            "full_chain_exact": byte_exact == len(stages) and len(stages) == max(0, len(shift_views) - 1),
            "structural_seriality_proven": True,
            "serial_state_chain_proven": True,
            "semantic_byte_fold_proven": False,
            "proof": "STRUCTURAL_DAG_SERIALITY",
            "promotion": "REPORT_ONLY",
        })
    return accepted


def _serial_packed_word_rounds(ir: SemanticIR, chains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sources = [int(x["source"]) for x in chains]
    rounds = []
    for left in sources:
        reachable = _forward_distances(ir, left, max_depth=64, max_nodes=4096)
        for right in sources:
            if left == right or right not in reachable:
                continue
            rounds.append({
                "from_source": left, "to_source": right,
                "distance": reachable[right],
                "kind": "PACKED_WORD_REACHABILITY_LINK",
                "legacy_kind": "SERIAL_PACKED_WORD_TRANSFORM",
                "proof": "STRUCTURAL_DAG_REACHABILITY",
                "path_relation_proven": True, "round_semantics_proven": False,
                "promotion": "REPORT_ONLY",
            })
    # Keep immediate relationships rather than every transitive pair.
    best: dict[int, dict[str, Any]] = {}
    for item in rounds:
        current = best.get(item["from_source"])
        if current is None or item["distance"] < current["distance"]:
            best[item["from_source"]] = item
    return [best[k] for k in sorted(best)]


def _byte_fold_chain_candidates(ir: SemanticIR) -> list[dict[str, Any]]:
    """Legacy low8-only chain detector retained as a secondary report surface."""
    candidates = []
    users: dict[int, list[int]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        for arg in node.args:
            users[arg].append(nid)
    for source in sorted(ir.nodes):
        chain = []
        current = source
        while True:
            nxt = [nid for nid in users.get(current, ())
                   if ir.nodes[nid].op in {"TRUNC8", "AND", "WRITE_LOW8", "XOR"}]
            if len(nxt) != 1 or ir.nodes[nxt[0]].metadata.get("packed_field_view"):
                break
            current = nxt[0]
            chain.append(current)
        if len(chain) < 4:
            continue
        fingerprints = [ir.fingerprint(nid, semantic=False) for nid in chain]
        semantic_fingerprints = [ir.fingerprint(nid, semantic=True) for nid in chain]
        candidates.append({
            "kind": "BYTE_FOLD_CHAIN_CANDIDATE", "candidate_class": "SERIAL_BYTE_FOLD",
            "source": source, "nodes": chain, "stages": len(chain),
            "stage_fingerprints": fingerprints,
            "semantic_stage_fingerprints": semantic_fingerprints,
            "alpha_normalized": True, "structural_only": True,
        })
    return candidates


def _modular_multiplier(support_a: tuple[tuple[int, int], ...],
                        support_b: tuple[tuple[int, int], ...], modulus: int) -> int | None:
    """Solve ``a*K == b (mod modulus)`` for every support coefficient."""
    residue, period = 0, 1
    for (_, a), (_, b) in zip(support_a, support_b):
        g = math.gcd(a, modulus)
        if b % g:
            return None
        reduced_modulus = modulus // g
        candidate = ((b // g) * pow(a // g, -1, reduced_modulus)) % reduced_modulus
        # All moduli here divide powers of two; intersect congruences directly.
        gcd_period = math.gcd(period, reduced_modulus)
        if (candidate - residue) % gcd_period:
            return None
        quotient = reduced_modulus // gcd_period
        if quotient == 1:
            adjustment = 0
        else:
            adjustment = ((candidate - residue) // gcd_period
                          * pow((period // gcd_period) % quotient, -1, quotient)) % quotient
        lcm = period // gcd_period * reduced_modulus
        residue += adjustment * period
        residue %= lcm
        period = lcm
    return residue % modulus


def _unwrap_boolean_alias(ir: SemanticIR, ident: int) -> int:
    seen: set[int] = set()
    while ident in ir.nodes and ident not in seen:
        seen.add(ident)
        node = ir.nodes[ident]
        if node.op in {"CANCEL", "TOMBSTONE", "COPY"} and len(node.args) == 1:
            ident = node.args[0]
            continue
        break
    return ident


def _binary_pair(ir: SemanticIR, ident: int, op: str) -> tuple[int, int] | None:
    ident = _unwrap_boolean_alias(ir, ident)
    node = ir.nodes.get(ident)
    if node is None or node.op != op or len(node.args) != 2:
        return None
    return tuple(sorted((_unwrap_boolean_alias(ir, node.args[0]),
                         _unwrap_boolean_alias(ir, node.args[1]))))


def _not_arg(ir: SemanticIR, ident: int) -> int | None:
    ident = _unwrap_boolean_alias(ir, ident)
    node = ir.nodes.get(ident)
    if node is not None and node.op == "NOT" and len(node.args) == 1:
        return _unwrap_boolean_alias(ir, node.args[0])
    return None


def _literal_pair(ir: SemanticIR, ident: int) -> dict[int, bool] | None:
    """Return a two-literal AND minterm as {base_node: positive_polarity}.

    This is purely syntactic over already-canonical NOT/AND nodes.  It is used
    only for exact two-variable bit-vector identities; no boolean-domain
    assumption is required because AND/OR/NOT act independently per bit.
    """
    pair = _binary_pair(ir, ident, "AND")
    if pair is None:
        return None
    out: dict[int, bool] = {}
    for factor in pair:
        negated = _not_arg(ir, factor)
        base = negated if negated is not None else _unwrap_boolean_alias(ir, factor)
        polarity = negated is None
        if base in out:
            return None
        out[int(base)] = polarity
    return out if len(out) == 2 else None


def _complementary_minterms(left: dict[int, bool] | None,
                            right: dict[int, bool] | None) -> tuple[tuple[int, int], str] | None:
    """Classify two minterms whose literal polarities are exact complements.

    For two variables A/B:
      ( A & ~B) | (~A &  B) == XOR(A,B)
      ( A &  B) | (~A & ~B) == XNOR(A,B)

    If both minterms are negated and ANDed, the result is the complement:
      ~(A&~B) & ~(~A&B) == XNOR(A,B)
      ~(A&B)  & ~(~A&~B) == XOR(A,B)
    """
    if left is None or right is None or set(left) != set(right) or len(left) != 2:
        return None
    keys = tuple(sorted(left))
    if not all(left[k] != right[k] for k in keys):
        return None
    positive_count = sum(1 for k in keys if left[k])
    relation = "MISMATCH_MINTERMS" if positive_count == 1 else "EQUALITY_MINTERMS"
    return (int(keys[0]), int(keys[1])), relation


def _selector_literal(ir: SemanticIR, ident: int) -> tuple[int, bool]:
    ident = _unwrap_boolean_alias(ir, ident)
    neg = _not_arg(ir, ident)
    if neg is not None:
        return int(neg), False
    return int(ident), True


def _bitselect_from_products(ir: SemanticIR, left_id: int, right_id: int) -> tuple[int, int, int] | None:
    """Match (F & ~P) | (T & P) with either product/operand order.

    Returns ``(selector, true_value, false_value)``.  The same matcher is valid
    for XOR of the two products because complementary selector terms are
    mutually exclusive, so XOR == OR exactly.
    """
    left = _binary_pair(ir, left_id, "AND")
    right = _binary_pair(ir, right_id, "AND")
    if left is None or right is None:
        return None
    left_factors = tuple(_unwrap_boolean_alias(ir, x) for x in left)
    right_factors = tuple(_unwrap_boolean_alias(ir, x) for x in right)
    for li, lfactor in enumerate(left_factors):
        lbase, lpol = _selector_literal(ir, lfactor)
        lpayload = left_factors[1 - li]
        for ri, rfactor in enumerate(right_factors):
            rbase, rpol = _selector_literal(ir, rfactor)
            if lbase != rbase or lpol == rpol:
                continue
            rpayload = right_factors[1 - ri]
            true_value = lpayload if lpol else rpayload
            false_value = rpayload if lpol else lpayload
            return int(lbase), int(true_value), int(false_value)
    return None


def _canonicalize_bitvector_boolean(ir: SemanticIR, meta: dict[str, Any]) -> int:
    """Rewrite exact width-generic XOR/XNOR/DeMorgan/MUX identities.

    Every rewrite below is a bit-vector identity.  No trace observation,
    finite-domain inference, MemorySSA merging, or boolean-only assumption is
    used.  In particular, structurally similar memory reads remain different
    values unless the IR already proves they are the same node.
    """
    stats = meta.setdefault("bitvector_boolean_stats", Counter())
    changes = 0
    for nid, node in list(sorted(ir.nodes.items())):
        if node.op == "TOMBSTONE":
            continue
        stats["candidates_seen"] += 1

        # A complementary-value mux is exactly XOR/XNOR.  This is the safe
        # endpoint of v526/v532-like networks when both memory arms already
        # resolve to the same logical node/MemorySSA value.
        if node.op == "BITSELECT" and len(node.args) == 3:
            selector, true_value, false_value = node.args
            if true_value == false_value:
                ir._rewrite_node(nid, replacement=true_value, reason="bitselect_identical_arms")
                stats["bitselect_identical_arm_rewrites"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue
            true_neg = _not_arg(ir, true_value)
            false_neg = _not_arg(ir, false_value)
            if true_neg is not None and true_neg == _unwrap_boolean_alias(ir, false_value):
                ir._rewrite_node(nid, op="XOR", args=tuple(sorted((selector, false_value))),
                                 proof=proof_max(node.proof, "ALGEBRAIC_PROVEN"),
                                 reason="bitselect_complementary_arms_xor")
                ir.nodes[nid].metadata.update({
                    "canonical": "XOR", "rewrite_shape": "BITSELECT_TRUE_NOTX_FALSE_X",
                    "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
                })
                stats["xor_shape_matches"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue
            if false_neg is not None and false_neg == _unwrap_boolean_alias(ir, true_value):
                ir._rewrite_node(nid, op="XNOR", args=tuple(sorted((selector, true_value))),
                                 proof=proof_max(node.proof, "ALGEBRAIC_PROVEN"),
                                 reason="bitselect_complementary_arms_xnor")
                ir.nodes[nid].metadata.update({
                    "canonical": "XNOR", "rewrite_shape": "BITSELECT_TRUE_X_FALSE_NOTX",
                    "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
                })
                stats["xnor_shape_matches"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue

        # Existing NOT nodes need their own canonicalization pass because a
        # child may have become XOR/XNOR only in the previous fixed-point round.
        if node.op == "NOT" and len(node.args) == 1:
            child_id = _unwrap_boolean_alias(ir, node.args[0])
            child = ir.nodes.get(child_id)
            if child is None:
                continue
            if child.op == "NOT" and len(child.args) == 1:
                ir._rewrite_node(nid, replacement=child.args[0], reason="bitvector_double_not")
                stats["double_not_rewrites"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue
            if child.op == "XOR" and len(child.args) == 2:
                ir._rewrite_node(nid, op="XNOR", args=child.args,
                                 proof=proof_max(node.proof, "ALGEBRAIC_PROVEN"),
                                 reason="bitvector_not_xor")
                ir.nodes[nid].metadata.update({
                    "canonical": "XNOR", "rewrite_shape": "NOT_XOR",
                    "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
                })
                stats["xnor_shape_matches"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue
            if child.op == "XNOR" and len(child.args) == 2:
                ir._rewrite_node(nid, op="XOR", args=child.args,
                                 proof=proof_max(node.proof, "ALGEBRAIC_PROVEN"),
                                 reason="bitvector_not_xnor")
                ir.nodes[nid].metadata.update({
                    "canonical": "XOR", "rewrite_shape": "NOT_XNOR",
                    "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
                })
                stats["xor_shape_matches"] += 1
                stats["rewrites"] += 1
                changes += 1
                continue
            if child.op in {"AND", "OR"} and len(child.args) == 2:
                ca = _not_arg(ir, child.args[0])
                cb = _not_arg(ir, child.args[1])
                if ca is not None and cb is not None:
                    dual = "OR" if child.op == "AND" else "AND"
                    ir._rewrite_node(nid, op=dual, args=tuple(sorted((ca, cb))),
                                     proof=proof_max(node.proof, "ALGEBRAIC_PROVEN"),
                                     reason="bitvector_demorgan")
                    ir.nodes[nid].metadata.update({
                        "canonical": dual, "rewrite_shape": f"DEMORGAN_{child.op}",
                        "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
                    })
                    stats["demorgan_rewrites"] += 1
                    stats["rewrites"] += 1
                    changes += 1
                continue
            continue

        if node.op not in {"AND", "OR", "XOR"} or len(node.args) != 2:
            continue
        a0, a1 = (_unwrap_boolean_alias(ir, x) for x in node.args)
        replacement_op: str | None = None
        replacement_args: tuple[int, ...] | None = None
        matched_shape: str | None = None

        # (A | B) & ~(A & B) == XOR(A,B)
        if node.op == "AND":
            for maybe_or, maybe_not in ((a0, a1), (a1, a0)):
                or_pair = _binary_pair(ir, maybe_or, "OR")
                neg = _not_arg(ir, maybe_not)
                and_pair = _binary_pair(ir, neg, "AND") if neg is not None else None
                if or_pair is not None and and_pair == or_pair:
                    replacement_op, replacement_args, matched_shape = "XOR", or_pair, "OR_AND_COMPLEMENT"
                    break

        # Two complementary minterms under OR: XOR or XNOR exactly.
        if replacement_op is None and node.op == "OR":
            relation = _complementary_minterms(_literal_pair(ir, a0), _literal_pair(ir, a1))
            if relation is not None:
                pair, kind = relation
                replacement_op = "XOR" if kind == "MISMATCH_MINTERMS" else "XNOR"
                replacement_args = pair
                matched_shape = f"OR_{kind}"

        # Negated complementary minterms under AND.  This catches both
        #   ~(B&~A) & ~(A&~B)       -> XNOR(A,B)
        # and
        #   ~(~A&~B) & ~(A&B)       -> XOR(A,B)
        if replacement_op is None and node.op == "AND":
            left_inner = _not_arg(ir, a0)
            right_inner = _not_arg(ir, a1)
            if left_inner is not None and right_inner is not None:
                relation = _complementary_minterms(
                    _literal_pair(ir, left_inner), _literal_pair(ir, right_inner))
                if relation is not None:
                    pair, kind = relation
                    replacement_op = "XNOR" if kind == "MISMATCH_MINTERMS" else "XOR"
                    replacement_args = pair
                    matched_shape = f"AND_NOT_{kind}"

        # (~A | B) & (A | ~B) == XNOR(A,B)
        if replacement_op is None and node.op == "AND":
            left_node = ir.nodes.get(a0)
            right_node = ir.nodes.get(a1)
            if left_node and right_node and left_node.op == right_node.op == "OR" and len(left_node.args) == len(right_node.args) == 2:
                def xor_clause(clause: SemNode):
                    out = []
                    for x, y in ((clause.args[0], clause.args[1]), (clause.args[1], clause.args[0])):
                        nx = _not_arg(ir, x)
                        if nx is not None:
                            out.append((nx, _unwrap_boolean_alias(ir, y)))
                    return out
                for neg_a, pos_b in xor_clause(left_node):
                    for neg_b, pos_a in xor_clause(right_node):
                        if neg_a == pos_a and neg_b == pos_b and neg_a != neg_b:
                            replacement_op, replacement_args = "XNOR", tuple(sorted((neg_a, neg_b)))
                            matched_shape = "EQUIVALENCE_CLAUSES"
                            break
                    if replacement_op:
                        break

        # Exact bitselect: (F & ~P) | (T & P).  Prefer XOR/XNOR above where
        # both payloads are merely the complementary second variable.
        if replacement_op is None and node.op in {"OR", "XOR"}:
            mux = _bitselect_from_products(ir, a0, a1)
            if mux is not None:
                replacement_op = "BITSELECT"
                replacement_args = mux
                matched_shape = "COMPLEMENTARY_SELECTOR_PRODUCTS"

        if replacement_op is None or replacement_args is None:
            stats["reject_no_known_shape"] += 1
            continue
        ir._rewrite_node(nid, op=replacement_op, args=replacement_args,
                         proof=proof_max(ir.nodes[nid].proof, "ALGEBRAIC_PROVEN"),
                         reason="bitvector_boolean_nf")
        ir.nodes[nid].metadata.update({
            "canonical": replacement_op,
            "bitvector_boolean_normal_form": True,
            "rewrite_shape": matched_shape,
            "proof_basis": "BITVECTOR_BOOLEAN_IDENTITY",
        })
        if replacement_op == "BITSELECT":
            ir.nodes[nid].metadata.update({
                "selector_polarity": "positive_true",
                "true_when": "P == 1", "false_when": "P == 0",
                "exclusivity_proof": "complementary_selector_terms",
            })
            stats["bitselect_shape_matches"] += 1
        else:
            stats[f"{replacement_op.lower()}_shape_matches"] += 1
        stats["rewrites"] += 1
        changes += 1
    return changes


def _signed_width(value: int, width: int) -> int:
    width = max(1, min(int(width or 64), 64))
    mask = (1 << width) - 1
    value &= mask
    sign = 1 << (width - 1)
    return value - (1 << width) if value & sign else value


def _fnv_small_multiplier(value: int, width: int, max_abs: int = 64) -> int | None:
    """Return k only for the conservative integer identity value == k*FNV_PRIME.

    We intentionally do NOT use the modular inverse of the odd FNV prime: in
    Z/2^64Z every coefficient could then be represented as P*k, making the
    label meaningless.  Only the ordinary signed representative and a small
    integer quotient are accepted.
    """
    signed = _signed_width(int(value), width)
    if signed == 0:
        return 0
    if signed % FNV64_PRIME:
        return None
    quotient = signed // FNV64_PRIME
    return int(quotient) if 0 < abs(quotient) <= max_abs else None


def _annotate_fnv_linear_combos(ir: SemanticIR, meta: dict[str, Any]) -> int:
    """Annotate exact common-FNV-prime subsets of AFFINE expressions.

    This is a presentation/canonicalization annotation only.  It proves a
    common integer factor; it does *not* identify the algorithm as FNV, merge
    memory reads, or infer a byte-wise hash recurrence.
    """
    factorizations: list[dict[str, Any]] = []
    partial: list[dict[str, Any]] = []
    terms_absorbed = 0
    for nid, node in sorted(ir.nodes.items()):
        if node.op != "AFFINE" or node.width != 64:
            continue
        raw_terms = [t for t in (node.metadata.get("terms") or []) if isinstance(t, dict) and int(t.get("coefficient", 0))]
        if not raw_terms:
            continue
        factored = []
        residual = []
        for term in raw_terms:
            coeff = int(term.get("coefficient", 0)) & MASK64
            mult = _fnv_small_multiplier(coeff, 64)
            record = {"node": int(term["node"]), "coefficient": coeff,
                      "signed_coefficient": _signed_width(coeff, 64)}
            if mult is not None:
                record["multiplier"] = mult
                factored.append(record)
            else:
                residual.append(record)
        bias = int(node.metadata.get("bias", 0)) & MASK64
        bias_mult = _fnv_small_multiplier(bias, 64) if bias else 0
        factor_atom_count = len(factored) + (1 if bias and bias_mult is not None else 0)
        if factor_atom_count >= 2:
            payload = {
                "node": nid,
                "prime": FNV64_PRIME,
                "prime_hex": f"0x{FNV64_PRIME:X}",
                "proof": "ALGEBRAIC_PROVEN_COMMON_INTEGER_FACTOR",
                "semantic_claim": "COMMON_FACTOR_ONLY_NOT_FNV_HASH_IDENTIFICATION",
                "factored_terms": factored,
                "residual_terms": residual,
                "bias": bias,
                "bias_multiplier": bias_mult if bias and bias_mult is not None else None,
                "residual_bias": 0 if (bias == 0 or bias_mult is not None) else bias,
                "all_terms_factored": not residual and (bias == 0 or bias_mult is not None),
                "term_count": len(raw_terms),
                "factored_atom_count": factor_atom_count,
                "origin_rips": [f"0x{x:X}" for x in node.origin_rips],
            }
            node.metadata["fnv_prime_factorization"] = payload
            factorizations.append(payload)
            terms_absorbed += factor_atom_count
        elif factored:
            partial.append({
                "node": nid, "fnv_multiple_terms": factored,
                "residual_terms": residual, "bias": bias,
                "reason": "INSUFFICIENT_FNV_MULTIPLE_ATOMS_FOR_FACTOR_GROUP",
            })
    meta["fnv_factorizations"] = factorizations
    meta["fnv_partial_candidates"] = partial[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT]
    meta["fnv_factorization_summary"] = {
        "prime": FNV64_PRIME,
        "prime_hex": f"0x{FNV64_PRIME:X}",
        "mode": "CONSERVATIVE_EXACT_SIGNED_SMALL_INTEGER_MULTIPLES",
        "factorization_groups": len(factorizations),
        "terms_absorbed": terms_absorbed,
        "partial_candidate_count": len(partial),
        "hash_semantics_proven": False,
    }
    return len(factorizations)


def _relaxed_memory_signature(ir: SemanticIR, ident: int) -> tuple[Any, ...] | None:
    ident = _unwrap_boolean_alias(ir, ident)
    node = ir.nodes.get(ident)
    if node is None:
        return None
    mi = node.memory_identity
    if node.op == "MEM_INPUT" and mi is not None:
        return ("MEM_INPUT", mi.kind, mi.frame, mi.slot, mi.address)
    if node.op in {"BASE_OFFSET_LOAD32", "BASE_OFFSET_LOAD64"}:
        return (node.op, str(node.metadata.get("base_reg") or "").lower(),
                int(node.metadata.get("field_offset", 0)))
    if node.op == "GS_LOAD64":
        return ("GS_LOAD64", int(node.metadata.get("offset", 0x18)))
    if node.op in {"FRAME_BOUNDARY_LOAD", "FRAME_PARENT_LOAD"}:
        index = node.args[1] if len(node.args) > 1 else (node.args[0] if node.args else None)
        fp = ir.fingerprint(index, semantic=True) if isinstance(index, int) and index in ir.nodes else None
        return (node.op, node.width, fp)
    if node.op in {"OBJECT_FIELD_LOAD32", "OBJECT_FIELD_LOAD64"}:
        return (node.op, int(node.metadata.get("field_offset", 0)))
    return None


def _memoryssa_record(node: SemNode) -> dict[str, Any] | None:
    mi = node.memory_identity
    return asdict(mi) if mi is not None else None


def _relaxed_value_equal(ir: SemanticIR, left: int, right: int) -> tuple[bool, dict[str, Any] | None]:
    left = _unwrap_boolean_alias(ir, left)
    right = _unwrap_boolean_alias(ir, right)
    if left == right:
        return True, None
    lk = _relaxed_memory_signature(ir, left)
    rk = _relaxed_memory_signature(ir, right)
    if lk is not None and lk == rk:
        return True, {"left": left, "right": right, "relaxed_signature": repr(lk)}
    return False, None


def _relaxed_minterm_match(ir: SemanticIR, left_id: int, right_id: int) -> dict[str, Any] | None:
    """Report a two-minterm relation that would hold after relaxed value merging."""
    def factors(term_id: int) -> list[tuple[int, bool]] | None:
        pair = _binary_pair(ir, term_id, "AND")
        if pair is None:
            return None
        result = []
        for factor in pair:
            neg = _not_arg(ir, factor)
            result.append((int(neg if neg is not None else _unwrap_boolean_alias(ir, factor)), neg is None))
        return result

    left = factors(left_id)
    right = factors(right_id)
    if left is None or right is None:
        return None
    import itertools
    for perm in itertools.permutations(right):
        required = []
        matched = True
        for (lb, lp), (rb, rp) in zip(left, perm):
            eq, relaxed = _relaxed_value_equal(ir, lb, rb)
            if not eq or lp == rp:
                matched = False
                break
            if relaxed is not None:
                required.append(relaxed)
        if not matched:
            continue
        if not required:
            return None  # exact matcher should already have handled it
        positive_count = sum(1 for _, polarity in left if polarity)
        return {
            "relation": "MISMATCH_MINTERMS" if positive_count == 1 else "EQUALITY_MINTERMS",
            "left_literals": left,
            "right_literals": list(perm),
            "required_relaxed_equalities": required,
        }
    return None


def _relaxed_boolean_candidates(ir: SemanticIR) -> list[dict[str, Any]]:
    """Find exact XOR/XNOR opportunities blocked only by relaxed memory equality."""
    out = []
    for nid, node in sorted(ir.nodes.items()):
        if len(out) >= FNV64_DIAGNOSTIC_SAMPLE_LIMIT:
            break
        if node.op == "BITSELECT" and len(node.args) == 3:
            selector, true_value, false_value = node.args
            true_neg = _not_arg(ir, true_value)
            false_neg = _not_arg(ir, false_value)
            if true_neg is not None:
                eq, relaxed = _relaxed_value_equal(ir, true_neg, false_value)
                if eq and relaxed is not None:
                    out.append({
                        "node": nid, "current_op": "BITSELECT",
                        "selector": selector, "true_value": true_value, "false_value": false_value,
                        "would_rewrite_to": "XOR",
                        "required_relaxed_equalities": [relaxed],
                        "status": "BLOCKED_RELAXED_VALUE_EQUALITY_NOT_PROVEN",
                    })
                    continue
            if false_neg is not None:
                eq, relaxed = _relaxed_value_equal(ir, false_neg, true_value)
                if eq and relaxed is not None:
                    out.append({
                        "node": nid, "current_op": "BITSELECT",
                        "selector": selector, "true_value": true_value, "false_value": false_value,
                        "would_rewrite_to": "XNOR",
                        "required_relaxed_equalities": [relaxed],
                        "status": "BLOCKED_RELAXED_VALUE_EQUALITY_NOT_PROVEN",
                    })
                    continue
        if node.op == "OR" and len(node.args) == 2:
            match = _relaxed_minterm_match(ir, node.args[0], node.args[1])
            if match is not None:
                out.append({
                    "node": nid,
                    "current_op": "OR",
                    "would_rewrite_to": "XOR" if match["relation"] == "MISMATCH_MINTERMS" else "XNOR",
                    **match,
                    "status": "BLOCKED_RELAXED_VALUE_EQUALITY_NOT_PROVEN",
                })
                continue
        if node.op == "AND" and len(node.args) == 2:
            li = _not_arg(ir, node.args[0])
            ri = _not_arg(ir, node.args[1])
            if li is not None and ri is not None:
                match = _relaxed_minterm_match(ir, li, ri)
                if match is not None:
                    out.append({
                        "node": nid,
                        "current_op": "AND_OF_NEGATED_MINTERMS",
                        "would_rewrite_to": "XNOR" if match["relation"] == "MISMATCH_MINTERMS" else "XOR",
                        **match,
                        "status": "BLOCKED_RELAXED_VALUE_EQUALITY_NOT_PROVEN",
                    })
    return out


def _fnv_aggressive_diagnostics(ir: SemanticIR, meta: dict[str, Any]) -> dict[str, Any]:
    """Report evidence needed before a less-conservative FNV/boolean pass.

    The report intentionally does not change the graph.  It groups memory-like
    values by an address/shape signature that ignores version/writer identity,
    then records exactly why those values are *not* currently mergeable.
    """
    groups: dict[tuple[Any, ...], list[int]] = defaultdict(list)
    for nid in ir.nodes:
        signature = _relaxed_memory_signature(ir, nid)
        if signature is not None:
            groups[signature].append(nid)

    memory_groups = []
    risky_nodes: set[int] = set()
    for signature, ids in sorted(groups.items(), key=lambda kv: repr(kv[0])):
        ids = sorted(set(ids))
        if len(ids) < 2:
            continue
        full_identities = [_memoryssa_record(ir.nodes[nid]) for nid in ids]
        underlying = [tuple(ir.nodes[nid].args) for nid in ids]
        versions = sorted({(rec or {}).get("version") for rec in full_identities}, key=repr)
        writers = sorted({((rec or {}).get("writer_idx"), (rec or {}).get("writer_rip")) for rec in full_identities}, key=repr)
        exact_same_args = len(set(underlying)) == 1
        exact_same_memoryssa = len({repr(rec) for rec in full_identities}) == 1 and full_identities[0] is not None
        base_keys = []
        for nid in ids:
            mi = ir.nodes[nid].memory_identity
            base_keys.append(repr(mi.base_key()) if mi is not None else None)
        if exact_same_args and exact_same_memoryssa:
            status = "SAME_VALUE_ALREADY_PROVABLE"
        elif len(set(base_keys)) == 1 and len(set(versions)) > 1:
            status = "BLOCKED_DIFFERENT_MEMORYSSA_VERSION"
            risky_nodes.update(ids)
        elif all(rec is None for rec in full_identities):
            status = "BLOCKED_NO_MEMORYSSA_IDENTITY"
            risky_nodes.update(ids)
        else:
            status = "BLOCKED_DISTINCT_PROVENANCE_OR_UNDERLYING_VALUE"
            risky_nodes.update(ids)
        bool_users = sorted({u for nid in ids for u in ir.users_index().get(nid, ())
                             if u in ir.nodes and ir.nodes[u].op in {"AND", "OR", "XOR", "XNOR", "NOT", "BITSELECT"}})
        memory_groups.append({
            "relaxed_signature": repr(signature),
            "node_ids": ids,
            "node_ops": [ir.nodes[n].op for n in ids],
            "underlying_args": [list(x) for x in underlying],
            "memoryssa": full_identities,
            "memory_base_keys": base_keys,
            "versions": versions,
            "writers": writers,
            "boolean_user_nodes": bool_users[:64],
            "boolean_user_count": len(bool_users),
            "status": status,
            "aggressive_merge_permitted": status == "SAME_VALUE_ALREADY_PROVABLE",
        })

    # Report-only hints for whether factor groups participate in a byte/state
    # recurrence.  This is evidence collection, never an FNV-hash rewrite.
    round_candidates = []
    for item in meta.get("fnv_factorizations", []):
        nid = int(item["node"])
        factor_nodes = [int(t["node"]) for t in item.get("factored_terms", [])]
        ops = [ir.nodes[n].op for n in factor_nodes if n in ir.nodes]
        byte_like = [n for n in factor_nodes if n in ir.nodes and (
            ir.nodes[n].op in {"TRUNC8", "WRITE_LOW8"}
            or bool(ir.nodes[n].metadata.get("low8_dependency"))
            or bool(ir.nodes[n].metadata.get("byte_view"))
        )]
        prior_factor_nodes = [n for n in factor_nodes if n in ir.nodes and ir.nodes[n].metadata.get("fnv_prime_factorization")]
        boolean_mix = [n for n in factor_nodes if n in ir.nodes and ir.nodes[n].op in {"XOR", "XNOR", "BITSELECT", "AND", "OR"}]
        if byte_like or prior_factor_nodes or boolean_mix:
            round_candidates.append({
                "node": nid,
                "factor_nodes": factor_nodes,
                "factor_node_ops": ops,
                "byte_like_inputs": byte_like,
                "prior_fnv_factorized_inputs": prior_factor_nodes,
                "boolean_mix_inputs": boolean_mix,
                "status": "REPORT_ONLY_POSSIBLE_FNV_STYLE_STATE_ROUND" if byte_like and boolean_mix else "COMMON_FACTOR_WITH_STRUCTURAL_HINTS",
                "hash_semantics_proven": False,
                "required_for_promotion": [
                    "prove state_i -> state_{i+1} recurrence on all relevant paths",
                    "prove byte/lane input identity and ordering",
                    "prove XOR/addition mixing matches an FNV variant rather than generic MBA",
                    "prove MemorySSA equality for any structurally repeated loads",
                ],
            })

    relaxed_boolean = _relaxed_boolean_candidates(ir)

    result = {
        "prime": FNV64_PRIME,
        "prime_hex": f"0x{FNV64_PRIME:X}",
        "conservative_mode": "EXACT_COMMON_FACTOR_ONLY",
        "hash_semantics_proven": False,
        "summary": {
            **dict(meta.get("fnv_factorization_summary", {})),
            "relaxed_memory_equivalence_groups": len(memory_groups),
            "blocked_relaxed_memory_groups": sum(x["status"].startswith("BLOCKED_") for x in memory_groups),
            "possible_round_candidates": len(round_candidates),
            "relaxed_boolean_candidates": len(relaxed_boolean),
            "risky_value_nodes": len(risky_nodes),
        },
        "factorizations": meta.get("fnv_factorizations", [])[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT],
        "partial_factor_candidates": meta.get("fnv_partial_candidates", [])[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT],
        "relaxed_memory_equivalence_groups": memory_groups[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT],
        "relaxed_boolean_candidates": relaxed_boolean[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT],
        "possible_fnv_round_candidates": round_candidates[:FNV64_DIAGNOSTIC_SAMPLE_LIMIT],
        "aggressive_mode_policy": {
            "currently_enabled": False,
            "never_merge_on_pretty_print_text_alone": True,
            "minimum_new_proof_needed": "MemorySSA/logical-value equality plus recurrence proof",
        },
    }
    meta["fnv_diagnostics"] = result
    return result

def _boolean_truth_table(ir: SemanticIR, root: int, leaves: list[int]) -> int | None:
    """Evaluate a small boolean DAG without expanding large symbolic graphs."""
    if len(leaves) > 6:
        return None
    leaf_pos = {nid: pos for pos, nid in enumerate(leaves)}
    result = 0
    for assignment in range(1 << len(leaves)):
        values: dict[int, int] = {}
        stack = [(root, False)]
        while stack:
            nid, done = stack.pop()
            if nid in values:
                continue
            node = ir.nodes.get(nid)
            if node is None:
                return None
            if nid in leaf_pos:
                values[nid] = (assignment >> leaf_pos[nid]) & 1
                continue
            if node.op == "CONST":
                values[nid] = int(node.observed_value or 0) & 1
                continue
            if not done:
                stack.append((nid, True))
                stack.extend((child, False) for child in node.args if child not in values)
                continue
            if node.op in {"BOOL", "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT", "SEXT", "ZEXT32", "COPY", "CANCEL"} and len(node.args) == 1:
                values[nid] = values[node.args[0]] & 1
            elif node.op in {"NOT", "NOT_BOOL"} and len(node.args) == 1:
                values[nid] = 1 ^ values[node.args[0]]
            elif node.op in {"AND", "AND_BOOL"} and len(node.args) == 2:
                values[nid] = values[node.args[0]] & values[node.args[1]]
            elif node.op in {"OR", "OR_BOOL"} and len(node.args) == 2:
                values[nid] = values[node.args[0]] | values[node.args[1]]
            elif node.op in {"XOR", "XOR_BOOL"} and len(node.args) == 2:
                values[nid] = values[node.args[0]] ^ values[node.args[1]]
            elif node.op == "XNOR" and len(node.args) == 2:
                values[nid] = 1 ^ values[node.args[0]] ^ values[node.args[1]]
            elif node.op == "BOOL_TABLE" and node.args:
                table = int(node.metadata.get("truth_table_bits", 0))
                index = sum(values[arg] << pos for pos, arg in enumerate(node.args))
                values[nid] = (table >> index) & 1
            else:
                return None
        if values.get(root, 0):
            result |= 1 << assignment
    return result


def _canonicalize_small_booleans(ir: SemanticIR, meta: dict[str, Any]) -> None:
    for nid, node in sorted(ir.nodes.items()):
        if node.op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY", "CONST"}:
            continue
        if node.op in {"AND_BOOL", "OR_BOOL"} and node.metadata.get("boolean_domain") == (0, 1):
            continue
        if node.width != 1 and node.op not in {"BOOL", "NOT_BOOL", "AND_BOOL", "OR_BOOL", "XOR_BOOL", "FLAGS_BITTEST"}:
            continue
        leaves = sorted(ir.leaves(nid))
        if len(leaves) > 3 or any(ir.nodes[x].op not in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY", "CONST"} for x in leaves):
            continue
        table = _boolean_truth_table(ir, nid, leaves)
        if table is None:
            continue
        fingerprint = hashlib.sha256(repr((len(leaves), table)).encode("ascii")).hexdigest()[:16]
        replacement = None
        if len(leaves) == 2:
            a, b = leaves
            if table == 0b0110:
                replacement = ir.make("XOR_BOOL" if node.width == 1 else "XOR", node.width, (a, b), proof=node.proof)
            elif table == 0b1001:
                replacement = ir.make("XNOR", node.width, (a, b), proof=node.proof)
            elif table == 0b1000:
                replacement = ir.make("AND_BOOL" if node.width == 1 else "AND", node.width, (a, b), proof=node.proof)
            elif table == 0b1110:
                replacement = ir.make("OR_BOOL" if node.width == 1 else "OR", node.width, (a, b), proof=node.proof)
        if replacement is None and table == 0:
            replacement = ir.const(node.width, 0)
        if replacement is None and table == (1 << (1 << len(leaves))) - 1:
            replacement = ir.const(node.width, 1)
        if replacement is None and len(leaves) <= 3:
            replacement = ir.make("BOOL_TABLE", node.width, tuple(leaves), proof=node.proof,
                                  metadata={"truth_table_bits": table, "leaf_count": len(leaves)})
        replacement_node = ir.nodes.get(replacement) if replacement is not None else None
        already_canonical = (replacement_node is not None and replacement_node.op == node.op
                             and replacement_node.width == node.width and replacement_node.args == tuple(leaves))
        if replacement is not None and replacement != nid and not already_canonical:
            ir.replace_uses(nid, replacement)
            meta.setdefault("graph_rewrites", 0)
            meta["graph_rewrites"] += 1
        node.metadata.update({"truth_table_fingerprint": fingerprint, "truth_table_leaves": leaves,
                              "truth_table_bits": table, "boolean_canonical": True})
        _record(meta, "boolean_truth_tables", {"node": nid, "leaves": leaves,
                                                "fingerprint": fingerprint, "bits": table})


def _propagate_domains(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Propagate exact small domains and known bits through the value DAG."""
    # Domains and boolean canonicalization only affect descendants.  Revisit a
    # node when one of its operands changes instead of rescanning the whole IR
    # once per possible propagation round.
    users: dict[int, list[int]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        for arg in node.args:
            users[arg].append(nid)
    pending = deque(sorted(ir.nodes))
    queued = set(ir.nodes)
    while pending:
        nid = pending.popleft()
        queued.discard(nid)
        node = ir.nodes.get(nid)
        if node is None:
            continue
        changed = False
        if True:
            mask = _recovery_mask(node.width)
            domains = [set(x for x in ir.nodes[a].domain if x is not None)
                       for a in node.args if a in ir.nodes and ir.nodes[a].domain is not None]
            domain: set[int] | None = ({x for x in node.domain if x is not None}
                                        if node.domain is not None else None)
            if node.op in {"SETCC", "FLAGS_BITTEST", "BOOL", "NOT_BOOL", "AND_BOOL", "OR_BOOL", "XOR_BOOL"}:
                domain = {0, 1}
            elif node.width == 1 and node.op in {"NOT", "AND", "OR", "XOR"}:
                # A one-bit IR value is a boolean even when its producer was
                # lowered without an explicit SETCC/bit-test marker.
                domain = {0, 1}
            elif node.op == "CONST":
                const_value = _const_node_value(ir, nid)
                domain = {const_value} if const_value is not None else None
            elif len(node.args) == 2 and len(domains) == 2 and all(len(x) <= 32 for x in domains):
                a, b = (sorted(x) for x in domains)
                values: set[int] = set()
                for x in a:
                    for y in b:
                        if node.op == "AND": v = x & y
                        elif node.op == "OR": v = x | y
                        elif node.op == "XOR": v = x ^ y
                        elif node.op == "ADD": v = x + y
                        elif node.op == "SUB": v = x - y
                        else: v = None
                        if v is not None: values.add(v & mask)
                if values and len(values) <= 32: domain = values
            if domain is not None and len(domain) <= 32:
                value = tuple(sorted(int(x) & mask for x in domain if x is not None))
                if node.domain != value:
                    node.domain = value
                    node.metadata["finite_domain"] = list(value)
                    changed = True
            if node.domain == (0, 1) and node.op in {"NOT", "AND", "OR", "XOR"}:
                new_op = {"NOT": "NOT_BOOL", "AND": "AND_BOOL", "OR": "OR_BOOL", "XOR": "XOR_BOOL"}[node.op]
                ir._rewrite_node(nid, op=new_op, reason="boolean_domain_projection")
                node = ir.nodes[nid]
                node.metadata["boolean_domain"] = (0, 1)
                _record(meta, "boolean_nodes", nid)
                changed = True
            if node.args:
                known_zero = None
                known_one = None
                children = [ir.nodes.get(a) for a in node.args]
                if any(child is None for child in children):
                    continue
                if node.op in {"AND", "AND_BOOL"} and len(children) == 2:
                    known_zero = (children[0].metadata.get("known_zero", 0) |
                                  children[1].metadata.get("known_zero", 0))
                    known_one = (children[0].metadata.get("known_one", 0) &
                                 children[1].metadata.get("known_one", 0))
                elif node.op in {"OR", "OR_BOOL"} and len(children) == 2:
                    known_zero = (children[0].metadata.get("known_zero", 0) &
                                  children[1].metadata.get("known_zero", 0))
                    known_one = (children[0].metadata.get("known_one", 0) |
                                 children[1].metadata.get("known_one", 0))
                elif node.op in {"XOR", "XOR_BOOL"} and len(children) == 2:
                    known_zero = ((children[0].metadata.get("known_zero", 0) & children[1].metadata.get("known_zero", 0)) |
                                  (children[0].metadata.get("known_one", 0) & children[1].metadata.get("known_one", 0)))
                    known_one = ((children[0].metadata.get("known_zero", 0) & children[1].metadata.get("known_one", 0)) |
                                 (children[0].metadata.get("known_one", 0) & children[1].metadata.get("known_zero", 0)))
                if known_zero is not None:
                    new_zero = known_zero & mask
                    new_one = known_one & mask
                    if (node.metadata.get("known_zero"), node.metadata.get("known_one")) != (new_zero, new_one):
                        changed = True
                    node.metadata["known_zero"] = new_zero
                    node.metadata["known_one"] = new_one
            if node.op in {"BOOL", "SETCC", "FLAGS_BITTEST", "NOT_BOOL", "AND_BOOL", "OR_BOOL", "XOR_BOOL"}:
                node.metadata["boolean_domain"] = (0, 1)
            if node.op == "CONST":
                node.metadata["known_zero"] = (~int(node.observed_value or 0)) & mask
                node.metadata["known_one"] = int(node.observed_value or 0) & mask
        if changed:
            for user in users.get(nid, ()):
                if user not in queued:
                    pending.append(user)
                    queued.add(user)


def _canonicalize_bool_roots(ir: SemanticIR, meta: dict[str, Any]) -> None:
    for nid, node in list(sorted(ir.nodes.items())):
        if node.op in {"SETCC", "FLAGS_BITTEST"}:
            node.metadata["boolean_domain"] = (0, 1)
            if node.domain is None:
                node.domain = (0, 1)
            if node.op == "SETCC":
                ir._rewrite_node(nid, op="BOOL", reason="setcc_boolean_root")
                ir.nodes[nid].metadata["canonical"] = "BOOL"
                _record(meta, "boolean_nodes", nid)
        elif node.op == "NOT" and node.args and ir.nodes.get(node.args[0]) and ir.nodes[node.args[0]].domain == (0, 1):
            ir._rewrite_node(nid, op="NOT_BOOL", reason="boolean_not_root")
            ir.nodes[nid].domain = (0, 1)
            _record(meta, "boolean_nodes", nid)


def _canonicalize_flag_state(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Make PUSHF/POPF state edges explicit without collapsing their bit bundle."""
    saves: list[int] = []
    users = Counter(arg for node in ir.nodes.values() for arg in node.args)
    for nid, node in list(sorted(ir.nodes.items())):
        if node.op in {"PUSHFQ", "PUSHFD", "SAVE_FLAGS"}:
            ir._rewrite_node(nid, op="SAVE_FLAGS", reason="canonicalize_save_flags")
            node = ir.nodes[nid]
            node.metadata.update({"canonical": "SAVE_FLAGS", "state_edge": True})
            saves.append(nid)
        elif node.op in {"POPFQ", "POPFD", "RESTORE_FLAGS"}:
            new_args = node.args
            if not new_args and saves:
                new_args = (saves[-1],)
            ir._rewrite_node(nid, op="RESTORE_FLAGS", args=new_args, reason="canonicalize_restore_flags")
            node = ir.nodes[nid]
            node.metadata.update({
                "canonical": "RESTORE_FLAGS",
                "state_edge": True,
                "dead": users[nid] == 0,
                "saved_flags": node.args[0] if node.args else None,
            })
            if saves:
                saves.pop()
            _record(meta, "flags", {"node": nid, "op": node.op, "proof": node.proof})


def _constant_operand(ir: SemanticIR, ident: int | None) -> int | None:
    return _const_node_value(ir, ident)


def _condition_mnemonic(node: SemNode) -> str:
    """Normalize Jcc/SETcc/CMOVcc spelling to the equivalent Jcc mnemonic."""
    raw = _jcc_mnemonic(node)
    if raw.startswith("set") and len(raw) > 3:
        return "j" + raw[3:]
    if raw.startswith("cmov") and len(raw) > 4:
        return "j" + raw[4:]
    return raw


def _predicate_flag_bits(mnem: str) -> tuple[str, ...]:
    mnem = str(mnem or "").lower()
    if mnem.startswith("set") and len(mnem) > 3:
        mnem = "j" + mnem[3:]
    elif mnem.startswith("cmov") and len(mnem) > 4:
        mnem = "j" + mnem[4:]
    if mnem in {"jc", "jb", "jnae", "jnc", "jnb", "jae"}:
        return ("cf",)
    if mnem in {"je", "jz", "jne", "jnz"}:
        return ("zf",)
    if mnem in {"js", "jns"}:
        return ("sf",)
    if mnem in {"jo", "jno"}:
        return ("of",)
    if mnem in {"jp", "jpe", "jnp", "jpo"}:
        return ("pf",)
    if mnem in {"jl", "jge"}:
        return ("sf", "of")
    if mnem in {"jle", "jg"}:
        return ("zf", "sf", "of")
    if mnem in {"jbe", "ja"}:
        return ("cf", "zf")
    return ()


def _flags_source_producer(ir: SemanticIR, ident: int | None) -> int | None:
    """Follow SAVE/RESTORE wrappers to the architectural producer."""
    seen: set[int] = set()
    while ident is not None and ident in ir.nodes and ident not in seen:
        seen.add(ident)
        node = ir.nodes[ident]
        if node.op in {"SAVE_FLAGS", "RESTORE_FLAGS", "SAVE_PREDICATE_FLAGS", "RESTORE_PREDICATE_FLAGS"} and node.args:
            # SAVE/RESTORE predicate wrappers keep the full-flags edge first.
            ident = node.args[0]
            continue
        return ident
    return None


def _flag_arg_index(ir: SemanticIR, node: SemNode) -> int | None:
    for pos in range(len(node.args) - 1, -1, -1):
        source = _flags_source_producer(ir, node.args[pos])
        if source is None:
            continue
        candidate = ir.nodes.get(source)
        if candidate and candidate.op in {
            "FLAGS", "FLAGS_BITTEST", "FLAGS_LOGIC", "FLAGS_SHIFT",
            "MACRO_FLAGS", "UNKNOWN_FLAGS",
        }:
            return pos
    return None


def _flag_projection(ir: SemanticIR, flags_id: int, bit: str,
                     meta: dict[str, Any]) -> int | None:
    """Return one exact architectural flag-bit projection when modelled.

    Unsupported producer/bit combinations are reported rather than guessed.
    """
    producer_id = _flags_source_producer(ir, flags_id)
    producer = ir.nodes.get(producer_id) if producer_id is not None else None
    if producer is None:
        return None
    bit = bit.lower()
    cache = producer.metadata.setdefault("flag_projections", {})
    cached = cache.get(bit)
    if isinstance(cached, int) and cached in ir.nodes:
        return cached

    def add(op: str, args: tuple[int, ...], *, proof: str | None = None, **details: Any) -> int:
        ident = ir.add(
            op, 1, args=args, proof=proof or producer.proof, scope=producer.scope,
            origin_rips=producer.origin_rips, origin_indices=producer.origin_indices,
            validation=producer.validation,
            metadata={"canonical": op, "source_flags": producer_id,
                      "flag_bit": bit, "proof_basis": "ARCHITECTURAL_FLAG_PROJECTION", **details},
        )
        cache[bit] = ident
        return ident

    def zero_pred(value: int, source_form: str) -> int:
        const = _constant_operand(ir, value)
        if const is not None:
            return ir.const(1, 1 if const == 0 else 0)
        vnode = ir.nodes[value]
        if vnode.op == "GS_LOAD64" and vnode.metadata.get("structural_proof"):
            return add("GS_FIELD_ZERO_TEST64", (value,), segment="GS",
                       offset=int(vnode.metadata.get("offset", 0x18)),
                       test_width=vnode.width, source_form=source_form)
        if vnode.op in {"LSHR", "SHR"} and len(vnode.args) == 2:
            shift = _constant_operand(ir, vnode.args[1])
            source = ir.nodes.get(vnode.args[0])
            if shift == 32 and source is not None and source.width == 64:
                return add("HIGH32_ZERO_GUARD", (vnode.args[0],),
                           test_width=64, source_form=source_form,
                           semantic_equivalence="unsigned_value_fits_u32")
        return add("ZERO_TEST_PREDICATE", (value,), test_width=vnode.width,
                   source_form=source_form, sense="zero")

    def sign_pred(value: int, source_form: str) -> int:
        vnode = ir.nodes[value]
        const = _constant_operand(ir, value)
        bit_index = max(0, vnode.width - 1)
        if const is not None:
            return ir.const(1, (int(const) >> bit_index) & 1)
        bit_node = ir.const(8, bit_index)
        if vnode.op == "GS_LOAD64" and vnode.metadata.get("structural_proof"):
            return add("GS_FIELD_SIGN_TEST64", (value,), segment="GS",
                       offset=int(vnode.metadata.get("offset", 0x18)),
                       test_width=vnode.width, bit=bit_index, source_form=source_form)
        return add("SIGN_TEST_PREDICATE", (value, bit_node),
                   test_width=vnode.width, bit=bit_index, source_form=source_form)

    def parity_pred(value: int, source_form: str) -> int:
        const = _constant_operand(ir, value)
        if const is not None:
            return ir.const(1, _even_parity8(int(const)))
        return add("PARITY_LOW8_PREDICATE", (value,), source_form=source_form)

    op = producer.op
    source_form = str(producer.text or producer.metadata.get("mnem") or op).split(None, 1)[0].upper()

    if op == "FLAGS_BITTEST" and len(producer.args) >= 2:
        if bit == "cf":
            result = add("BIT_TEST_PREDICATE", tuple(producer.args[:2]),
                         bit=_constant_operand(ir, producer.args[1]), source_form="BT")
            return result

    result_value: int | None = None
    left = right = None
    lv = rv = None

    if op == "FLAGS" and len(producer.args) >= 2:
        left, right = producer.args[:2]
        lv, rv = _constant_operand(ir, left), _constant_operand(ir, right)
        mnem = str(producer.text or "").strip().split(None, 1)[0].lower()
        width = max(ir.nodes[left].width, ir.nodes[right].width)
        if mnem == "test":
            result_value = ir.make("AND", width, (left, right), proof=producer.proof)
            if bit in {"cf", "of"}:
                result = ir.const(1, 0)
                cache[bit] = result
                return result
        else:  # CMP semantics; lowering uses FLAGS only for CMP/TEST.
            result_value = ir.make("SUB", width, (left, right), proof=producer.proof)
            if bit == "cf":
                if rv == 0 or left == right:
                    result = ir.const(1, 0)
                    cache[bit] = result
                    return result
                return add("CMP_CF_PREDICATE", (left, right), source_form="CMP",
                           semantics="unsigned_borrow")
            if bit == "of":
                if rv == 0 or left == right:
                    result = ir.const(1, 0)
                    cache[bit] = result
                    return result
                return add("CMP_OF_PREDICATE", (left, right), source_form="CMP",
                           semantics="signed_sub_overflow")
    elif op == "FLAGS_LOGIC" and producer.args:
        result_value = producer.args[0]
        if bit in {"cf", "of"}:
            result = ir.const(1, 0)
            cache[bit] = result
            return result
        source_form = "LOGIC_RESULT"
    elif op == "FLAGS_SHIFT" and producer.args:
        # FLAGS_SHIFT stores (pre_value, count, result).  ZF/SF/PF are
        # projections of the result; CF/OF require the pre-value/count contract.
        result_value = producer.args[-1]
        source_form = "SHIFT_RESULT"
        if bit in {"cf", "of"}:
            meta.setdefault("flag_projection_gaps", []).append({
                "producer": producer_id, "producer_op": op, "flag_bit": bit,
                "reason": "SHIFT_CF_OF_SOURCE_COUNT_NOT_MODELED",
                "origin_rips": [f"0x{x:X}" for x in producer.origin_rips],
            })
            return None

    if result_value is not None:
        if bit == "zf":
            result = zero_pred(result_value, source_form)
            cache[bit] = result
            return result
        if bit == "sf":
            result = sign_pred(result_value, source_form)
            cache[bit] = result
            return result
        if bit == "pf":
            result = parity_pred(result_value, source_form)
            cache[bit] = result
            return result

    meta.setdefault("flag_projection_gaps", []).append({
        "producer": producer_id, "producer_op": producer.op,
        "flag_bit": bit, "reason": "FLAG_PROJECTION_NOT_MODELED",
        "origin_rips": [f"0x{x:X}" for x in producer.origin_rips],
        "instruction": producer.text,
    })
    return None


def _condition_predicate(ir: SemanticIR, flags_id: int, condition: str,
                         meta: dict[str, Any]) -> tuple[int | None, dict[str, int]]:
    """Build an exact boolean predicate from per-bit flag projections."""
    condition = str(condition or "").lower()
    bits = _predicate_flag_bits(condition)
    projections: dict[str, int] = {}
    for bit in bits:
        pred = _flag_projection(ir, flags_id, bit, meta)
        if pred is None:
            return None, projections
        projections[bit] = pred

    def inv(x: int) -> int:
        cv = _constant_operand(ir, x)
        if cv is not None:
            return ir.const(1, 0 if cv else 1)
        return ir.make("NOT_BOOL", 1, (x,), proof=ir.nodes[x].proof)

    def bor(a: int, b: int) -> int:
        av, bv = _constant_operand(ir, a), _constant_operand(ir, b)
        if av is not None:
            return ir.const(1, 1) if av else b
        if bv is not None:
            return ir.const(1, 1) if bv else a
        if a == b:
            return a
        return ir.make("OR_BOOL", 1, (a, b), proof=proof_min(ir.nodes[a].proof, ir.nodes[b].proof))

    def bxor(a: int, b: int) -> int:
        av, bv = _constant_operand(ir, a), _constant_operand(ir, b)
        if av is not None:
            return inv(b) if av else b
        if bv is not None:
            return inv(a) if bv else a
        if a == b:
            return ir.const(1, 0)
        return ir.make("XOR_BOOL", 1, (a, b), proof=proof_min(ir.nodes[a].proof, ir.nodes[b].proof))

    if condition in {"je", "jz"}:
        return projections["zf"], projections
    if condition in {"jne", "jnz"}:
        return inv(projections["zf"]), projections
    if condition in {"js"}:
        return projections["sf"], projections
    if condition in {"jns"}:
        return inv(projections["sf"]), projections
    if condition in {"jo"}:
        return projections["of"], projections
    if condition in {"jno"}:
        return inv(projections["of"]), projections
    if condition in {"jc", "jb", "jnae"}:
        return projections["cf"], projections
    if condition in {"jnc", "jnb", "jae"}:
        return inv(projections["cf"]), projections
    if condition in {"jp", "jpe"}:
        return projections["pf"], projections
    if condition in {"jnp", "jpo"}:
        return inv(projections["pf"]), projections
    if condition in {"jl", "jge", "jle", "jg"}:
        less = bxor(projections["sf"], projections["of"])
        if condition == "jl":
            return less, projections
        if condition == "jge":
            return inv(less), projections
        le = bor(projections["zf"], less)
        return (le if condition == "jle" else inv(le)), projections
    if condition in {"jbe", "ja"}:
        below_equal = bor(projections["cf"], projections["zf"])
        return (below_equal if condition == "jbe" else inv(below_equal)), projections
    return None, projections


def _canonicalize_state_semantics(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Thread FLAGS by architectural bit and only specialize at the consumer."""
    projection_diags = meta.setdefault("flag_projection_diagnostics", [])
    required_by_producer: dict[int, set[str]] = defaultdict(set)

    consumers = [
        (nid, node) for nid, node in sorted(ir.nodes.items())
        if node.op in {"JCC", "SETCC", "BOOL", "SELECT", "CMOVCC"} and node.args
    ]
    for nid, node in consumers:
        condition = _condition_mnemonic(node)
        flag_pos = _flag_arg_index(ir, node)
        if flag_pos is None or not _predicate_flag_bits(condition):
            if node.op in {"JCC", "SETCC", "SELECT", "CMOVCC"}:
                projection_diags.append({
                    "consumer": nid, "condition": condition,
                    "reason": "NO_FLAGS_ARGUMENT_OR_UNSUPPORTED_CONDITION",
                    "consumer_op": node.op, "instruction": node.text,
                })
            continue
        flags_id = node.args[flag_pos]
        producer_id = _flags_source_producer(ir, flags_id)
        predicate, projections = _condition_predicate(ir, flags_id, condition, meta)
        if producer_id is not None:
            required_by_producer[producer_id].update(_predicate_flag_bits(condition))
        if predicate is None:
            projection_diags.append({
                "consumer": nid, "condition": condition, "flags": flags_id,
                "producer": producer_id, "projection_nodes": projections,
                "reason": "REQUIRED_FLAG_PROJECTION_UNAVAILABLE",
                "instruction": node.text,
            })
            continue

        if node.op in {"SETCC", "BOOL"} and condition.startswith("j"):
            ir.replace_uses(nid, predicate, reason="setcc_consumer_flag_projection")
        else:
            new_args = list(node.args)
            new_args[flag_pos] = predicate
            ir._rewrite_node(nid, args=tuple(new_args), reason="consumer_flag_projection")
            node = ir.nodes[nid]
            known_projection_bits = {
                bit.upper(): int(_constant_operand(ir, pred))
                for bit, pred in projections.items()
                if _constant_operand(ir, pred) is not None
            }
            projection_reason = (
                "consumer-aware flag projection [" +
                ",".join(f"{bit}={value}" for bit, value in sorted(known_projection_bits.items())) +
                "]"
            ) if known_projection_bits else "consumer-aware flag projection"
            node.metadata.update({
                "predicate_node": predicate,
                "predicate_proof": ir.nodes[predicate].proof,
                "condition_projection": condition,
                "condition_projection_reason": projection_reason,
                "consumed_flag_bits": list(_predicate_flag_bits(condition)),
                "source_flags_for_projection": flags_id,
                "flags_producer_for_projection": producer_id,
            })
        projection_diags.append({
            "consumer": nid, "condition": condition, "flags": flags_id,
            "producer": producer_id, "predicate": predicate,
            "predicate_op": ir.nodes[predicate].op,
            "projection_nodes": projections,
            "reason": "PROJECTED",
            "instruction": node.text,
        })
        _record(meta, "predicates", {
            "node": predicate, "kind": ir.nodes[predicate].op,
            "consumer": nid, "proof": ir.nodes[predicate].proof,
            "flag_bits": list(_predicate_flag_bits(condition)),
        })

    # Full RFLAGS remains physical state.  The predicate-state side edge records
    # only projections that are demonstrably required by downstream consumers.
    save_predicate_nodes: dict[int, int] = {}
    for nid, node in list(sorted(ir.nodes.items())):
        if node.op != "SAVE_FLAGS":
            continue
        producer_id = _flags_source_producer(ir, nid)
        live_bits = sorted(required_by_producer.get(producer_id, set()))
        projection_nodes = []
        if producer_id is not None:
            for bit in live_bits:
                projection = _flag_projection(ir, producer_id, bit, meta)
                if projection is not None:
                    projection_nodes.append(projection)
        pred_state = ir.add(
            "SAVE_PREDICATE_FLAGS", 1, args=(nid, *projection_nodes), proof=node.proof,
            origin_rips=node.origin_rips, origin_indices=node.origin_indices,
            metadata={"linked_flags": nid, "flags_producer": producer_id,
                      "live_flag_bits": live_bits,
                      "projection_nodes": projection_nodes,
                      "proof_basis": "CONSUMER_DRIVEN_FLAG_LIVENESS"},
        )
        save_predicate_nodes[nid] = pred_state
        node.metadata.update({"predicate_state_node": pred_state, "live_flag_bits": live_bits})
        _record(meta, "flags", {
            "node": pred_state, "op": node.op, "kind": "SAVE_PREDICATE_FLAGS",
            "live_flag_bits": live_bits, "projection_nodes": projection_nodes,
            "proof": node.proof,
        })

    for nid, node in list(sorted(ir.nodes.items())):
        if node.op != "RESTORE_FLAGS":
            continue
        linked = node.args[0] if node.args else None
        linked_save = linked if linked in save_predicate_nodes else None
        producer_id = _flags_source_producer(ir, nid)
        live_bits = sorted(required_by_producer.get(producer_id, set()))
        args = [nid]
        if linked_save is not None:
            args.append(save_predicate_nodes[linked_save])
        pred_state = ir.add(
            "RESTORE_PREDICATE_FLAGS", 1, args=tuple(args), proof=node.proof,
            origin_rips=node.origin_rips, origin_indices=node.origin_indices,
            metadata={"linked_flags": linked, "flags_producer": producer_id,
                      "live_flag_bits": live_bits,
                      "saved_predicate_state": save_predicate_nodes.get(linked_save),
                      "dead": not live_bits,
                      "proof_basis": "CONSUMER_DRIVEN_FLAG_LIVENESS"},
        )
        node.metadata.update({"predicate_state_node": pred_state, "live_flag_bits": live_bits,
                              "dead_predicate_restore": not live_bits})
        _record(meta, "flags", {
            "node": pred_state, "op": node.op, "kind": "RESTORE_PREDICATE_FLAGS",
            "live_flag_bits": live_bits, "dead": not live_bits,
            "canonical": "DEAD_PREDICATE_RESTORE" if not live_bits else "RESTORE_PREDICATE_FLAGS",
            "proof": node.proof,
        })

    meta["dead_predicate_restores"] = [
        nid for nid, n in ir.nodes.items() if n.metadata.get("dead_predicate_restore")
    ]
    meta["flag_projection_summary"] = {
        "consumers_seen": len(consumers),
        "projected": sum(1 for x in projection_diags if x.get("reason") == "PROJECTED"),
        "gaps": sum(1 for x in projection_diags if x.get("reason") != "PROJECTED"),
        "gs_zero_tests": sum(1 for n in ir.nodes.values() if n.op == "GS_FIELD_ZERO_TEST64"),
        "gs_sign_tests": sum(1 for n in ir.nodes.values() if n.op == "GS_FIELD_SIGN_TEST64"),
        "high32_zero_guards": sum(1 for n in ir.nodes.values() if n.op == "HIGH32_ZERO_GUARD"),
    }


def _canonicalize_memory_semantics(ir: SemanticIR, meta: dict[str, Any]) -> None:
    """Recover segment/base-offset identity conservatively from correlated metadata."""
    users = ir.users_index()
    for nid, node in list(sorted(ir.nodes.items())):
        if node.op not in {"MEM_INPUT", "MEMDEF"} or node.memory_identity is None:
            continue
        # Lowering may already have wrapped this physical memory value in the
        # semantic access form.  Do not create a second GS/base-offset layer.
        existing_ops = {ir.nodes[u].op for u in users.get(nid, set()) if u in ir.nodes}
        details = node.metadata
        segment = str(details.get("segment") or details.get("seg") or "").upper()
        offset = parse_int(details.get("offset"))
        base = details.get("base") or details.get("base_reg") or details.get("object_base")
        syntax_ok = details.get("syntax_correlated") is True
        if segment == "GS" and offset == 0x18 and node.width == 64:
            if "GS_LOAD64" in existing_ops:
                continue
            ir._rewrite_node(nid, op="GS_LOAD64")
            ir.nodes[nid].metadata.update({
                "segment": "GS", "offset": 0x18,
                "structural_proof": "SEGMENT_RELATIVE_GS_OFFSET",
            })
            meta.setdefault("gs_loads", []).append({"node": nid, "segment": "GS", "offset": 0x18,
                                                     "proof": node.proof})
        elif base is not None and offset is not None and node.width in {32, 64} and syntax_ok:
            base_lower = str(base).lower()
            if base_lower == "rsp" or node.memory_identity.kind == "FRAME_LOCAL":
                meta.setdefault("stack_base_offset_suppressed", []).append({
                    "node": nid, "width": node.width, "base": str(base), "offset": offset,
                    "memory_identity": repr(node.memory_identity.base_key()),
                    "reason": "FRAME_LOCAL_ALREADY_HAS_MEMORYSSA_IDENTITY",
                })
                continue
            expected = f"BASE_OFFSET_LOAD{node.width}"
            if expected in existing_ops:
                continue
            ir._rewrite_node(nid, op=expected, reason="base_offset_memory_semantics")
            ir.nodes[nid].metadata.update({
                "base_reg": str(base), "field_offset": offset,
                "structural_proof": "BASE_PLUS_CONSTANT_OFFSET",
            })
            meta.setdefault("base_offset_loads", []).append({"node": nid, "width": node.width,
                                                              "base": str(base), "offset": offset,
                                                              "proof": node.proof})

def _memory_clusters(ir: SemanticIR) -> list[dict[str, Any]]:
    buckets: dict[tuple, dict[str, Any]] = {}
    for nid, node in ir.nodes.items():
        mi = node.memory_identity
        if mi is None:
            continue
        base = (mi.kind, mi.frame) if mi.kind == "FRAME_LOCAL" else (mi.kind, (mi.address or 0) & ~0xFFF)
        offset = mi.slot if mi.kind == "FRAME_LOCAL" else (mi.address - base[1] if mi.address is not None else None)
        bucket = buckets.setdefault(base, {"count": 0, "offsets": set(), "nodes": []})
        bucket["count"] += 1
        if offset is not None:
            bucket["offsets"].add(offset)
        if len(bucket["nodes"]) < 8:
            bucket["nodes"].append(nid)
    out = []
    for base, bucket in sorted(buckets.items(), key=repr):
        offsets = sorted(bucket["offsets"])
        stride = None
        if len(offsets) > 1:
            diffs = {b - a for a, b in zip(offsets, offsets[1:])}
            if len(diffs) == 1: stride = next(iter(diffs))
        out.append({"base": repr(base), "kind": base[0], "offsets": offsets,
                    "stride": stride, "count": bucket["count"],
                    "representatives": bucket["nodes"]})
    return out


def _fast_seed_fingerprints(ir: SemanticIR) -> tuple[dict[int, str], dict[int, str]]:
    """Hash the DAG in real postorder, independent of insertion order."""
    structural: dict[int, str] = {}
    semantic: dict[int, str] = {}
    for root in sorted(ir.nodes):
        stack = [(root, False)]
        while stack:
            nid, expanded = stack.pop()
            if nid in structural or nid not in ir.nodes:
                continue
            node = ir.nodes[nid]
            if not expanded and node.args and node.op not in {"LOOP_CARRY"}:
                stack.append((nid, True))
                stack.extend((arg, False) for arg in reversed(node.args) if arg not in structural)
                continue
            if node.op == "CONST":
                shape = ("CONST", node.width, node.observed_value)
            elif node.op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "UNRESOLVED", "UNRESOLVED_ADDRESS", "LOOP_CARRY"} or not node.args:
                shape = ("LEAF", node.op, node.width, node_input_name(node))
            else:
                shape = (node.op, node.width, tuple(structural.get(arg, f"missing:{arg}") for arg in node.args))
            structural[nid] = hashlib.sha256(repr(shape).encode("utf-8")).hexdigest()[:24]
            sem_op = "COPY" if node.op in {"CANCEL", "TOMBSTONE"} else node.op
            semantic[nid] = hashlib.sha256(repr((sem_op, node.width, tuple(semantic.get(arg, f"missing:{arg}") for arg in node.args))).encode("utf-8")).hexdigest()[:24]
    return structural, semantic


def mine_state_analyzer_candidates(ir: SemanticIR, fanout: Counter,
                                   consumers_by_node: dict[int, list[int]],
                                   structural: dict[int, str], semantic: dict[int, str]) -> list[dict[str, Any]]:
    """Report neutral high-fanout state-analysis hubs; never names a value."""
    users = consumers_by_node
    candidates = []
    for hub, count in sorted(fanout.items()):
        if count < 8 or hub not in ir.nodes:
            continue
        seen: set[int] = set()
        queue = deque(users.get(hub, []))
        while queue:
            nid = queue.popleft()
            if nid in seen or nid not in ir.nodes:
                continue
            seen.add(nid)
            queue.extend(users.get(nid, []))
        predicates = sorted(n for n in seen if ir.nodes[n].op in {"JCC", "SETCC", "SELECT"})
        selects = sorted(n for n in seen if ir.nodes[n].op == "SELECT")
        outputs = sorted(n for n in seen if ir.nodes[n].op in {"MEMDEF", "STORE_EXT", "RETURN"} or ir.nodes[n].memory_identity)
        slots = sorted({repr(ir.nodes[n].memory_identity.base_key()) for n in outputs if ir.nodes[n].memory_identity})
        output_keys = set(slots) | {f"node:{n}" for n in outputs if not ir.nodes[n].memory_identity}
        if len(predicates) < 2 or len(selects) < 2 or len(output_keys) < 2:
            continue
        node = ir.nodes[hub]
        source = {
            "node": hub, "op": node.op, "width": node.width,
            "rips": [f"0x{x:X}" for x in node.origin_rips],
            "instruction": node.text,
        }
        all_rips = [r for n in [hub, *seen] for r in ir.nodes[n].origin_rips]
        bundles = sorted({str(ir.nodes[n].metadata.get("predicate_bundle_name") or
                                ir.nodes[n].metadata.get("predicate_cse_group") or "")
                          for n in predicates if ir.nodes[n].metadata.get("predicate_bundle_name") or ir.nodes[n].metadata.get("predicate_cse_group")})
        dispatch = [{"node": n, "rip": f"0x{ir.nodes[n].origin_rips[0]:X}" if ir.nodes[n].origin_rips else None,
                     "instruction": ir.nodes[n].text, "successor": _hex_target_from_text(ir.nodes[n].text)}
                    for n in sorted(seen) if ir.nodes[n].op in {"JUMP", "JCC"}]
        packed = [group for group in ir.recovery_metadata.get("packed_groups", [])
                  if group.get("source") == hub]
        serial_byte_subchains = []
        for chain in ir.recovery_metadata.get("serial_byte_state_chain_candidates", []):
            chain_source = chain.get("source")
            chain_nodes = {
                int(stage.get("join_node")) for stage in chain.get("stages", [])
                if isinstance(stage, dict) and stage.get("join_node") is not None
            }
            chain_nodes.update(
                int(view.get("node")) for view in chain.get("shift_views", [])
                if isinstance(view, dict) and view.get("node") is not None
            )
            if chain_source == hub or hub in chain_nodes or bool(seen & chain_nodes):
                serial_byte_subchains.append({
                    "source": chain_source,
                    "stage_count": chain.get("stage_count", 0),
                    "byte_exact_stage_evidence": chain.get("byte_exact_stage_evidence", 0),
                    "all_stages_exact_bytes": bool(chain.get("all_stages_exact_bytes")),
                    "detected_stage_count": chain.get("detected_stage_count", 0),
                    "stage_coverage_fraction": chain.get("stage_coverage_fraction", 0.0),
                    "exact_detected_stage_count": chain.get("exact_detected_stage_count", 0),
                    "exact_detected_stage_fraction": chain.get("exact_detected_stage_fraction", 0.0),
                    "all_detected_stages_exact_bytes": bool(chain.get("all_detected_stages_exact_bytes")),
                    "all_adjacent_pairs_covered": bool(chain.get("all_adjacent_pairs_covered")),
                    "full_chain_exact": bool(chain.get("full_chain_exact")),
                    "structural_seriality_proven": True,
                    "semantic_byte_fold_proven": False,
                    "proof": chain.get("proof"),
                    "promotion": chain.get("promotion", "REPORT_ONLY"),
                    "overlap_nodes": sorted((seen | {hub}) & chain_nodes)[:32],
                })
        derived_views = sorted(n for n in seen if ir.nodes[n].op in {"COPY", "NOT", "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT32"})
        output_slots = sorted(output_keys)
        direct_consumers = sorted(set(users.get(hub, [])))
        category_ids = {
            "derived_views": derived_views,
            "predicates": predicates,
            "selects": selects,
            "outputs": output_slots,
            "consumers": direct_consumers,
        }
        summaries = {name: _id_summary(ids) for name, ids in category_ids.items()}
        dispatch_summary = _id_summary(
            (entry.get("node"), entry.get("rip"), entry.get("successor")) for entry in dispatch
        )
        candidates.append({
            "kind": "STATE_ANALYZER_CANDIDATE", "source": source,
            "fanout": count, "derived_views": summaries["derived_views"]["samples"],
            "predicate_bundles": bundles, "predicate_consumers": summaries["predicates"]["samples"],
            "select_consumers": summaries["selects"]["samples"], "output_slots": summaries["outputs"]["samples"],
            "consumers": summaries["consumers"]["samples"],
            "counts": {name: item["count"] for name, item in summaries.items()},
            "samples": {name: item["samples"] for name, item in summaries.items()},
            "fingerprints": {name: item["fingerprint"] for name, item in summaries.items()},
            "dispatch_successors": dispatch[:16], "dispatch_count": len(dispatch),
            "dispatch_fingerprint": dispatch_summary["fingerprint"],
            "rip_range": {"min": f"0x{min(all_rips):X}" if all_rips else None, "max": f"0x{max(all_rips):X}" if all_rips else None},
            "structural_fingerprint": structural.get(hub), "semantic_fingerprint": semantic.get(hub),
            "packed_source_view_groups": packed,
            "serial_byte_subchains": serial_byte_subchains,
            "serial_byte_subchain_count": len(serial_byte_subchains),
            "candidate_status": "REPORT_ONLY_NO_STATE_ANALYZER_PROMOTION",
            "recomputed_after_byte_recovery": True,
        })
    return candidates


def _aggregate_zero_arity_gaps(gaps: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate report rows by logical producer RIP, not transient SemNode ID."""
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    for gap in gaps:
        source_rip = gap.get("rip")
        key = (source_rip,) if source_rip is not None else (None, gap.get("source_row", {}).get("idx"))
        item = grouped.get(key)
        if item is None:
            item = {k: v for k, v in gap.items() if k not in {"consumers", "node"}}
            item["source_rip"] = source_rip
            item["occurrence_count"] = 0
            item["consumer_count"] = 0
            item["consumer_samples"] = []
            item["occurrence_node_samples"] = []
            item["_consumer_keys"] = set()
            grouped[key] = item
        item["occurrence_count"] += 1
        if len(item["occurrence_node_samples"]) < 16 and gap.get("node") is not None:
            item["occurrence_node_samples"].append(gap["node"])
        for consumer in gap.get("consumers", []):
            ckey = (consumer.get("node"), consumer.get("rip")) if isinstance(consumer, dict) else consumer
            if ckey not in item["_consumer_keys"]:
                item["_consumer_keys"].add(ckey)
                item["consumer_count"] += 1
                if len(item["consumer_samples"]) < 16:
                    item["consumer_samples"].append(consumer)
        item.pop("consumers", None)
    for item in grouped.values():
        item.pop("_consumer_keys", None)
    return list(grouped.values())


def _add_zero_arity_gap(meta: dict[str, Any], gap: dict[str, Any]) -> None:
    """Merge one gap into a bounded logical-producer report bucket."""
    groups = meta.setdefault("_zero_arity_gap_groups", {})
    source_rip = gap.get("rip")
    key = (source_rip,) if source_rip is not None else (None, gap.get("source_row", {}).get("idx"))
    encoded_key = repr(key)
    item = groups.get(encoded_key)
    if item is None:
        item = {k: v for k, v in gap.items() if k not in {"consumers", "node"}}
        item.update({"source_rip": source_rip, "occurrence_count": 0, "consumer_count": 0,
                     "consumer_samples": [], "occurrence_node_samples": [], "_consumer_keys": set()})
        groups[encoded_key] = item
    item["occurrence_count"] += 1
    if gap.get("node") is not None and len(item["occurrence_node_samples"]) < 16:
        item["occurrence_node_samples"].append(gap["node"])
    for consumer in gap.get("consumers", []):
        ckey = (consumer.get("node"), consumer.get("rip")) if isinstance(consumer, dict) else consumer
        if ckey not in item["_consumer_keys"]:
            item["_consumer_keys"].add(ckey)
            item["consumer_count"] += 1
            if len(item["consumer_samples"]) < 16:
                item["consumer_samples"].append(consumer)


def _dispatch_boundary_gap_reports(ir: SemanticIR) -> list[dict[str, Any]]:
    """Report unresolved values that appear immediately after an observed dispatch.

    This is diagnostic only.  It never aliases a target address with a carried
    register value; it records the evidence needed to prove or reject that
    boundary-carry hypothesis on the next run.
    """
    if not ir.source_rows:
        return []
    rows = sorted(ir.source_rows, key=lambda r: int(r.get("idx", -1)))
    positions = {int(row.get("idx", -1)): pos for pos, row in enumerate(rows)}
    reports = []
    for nid, node in sorted(ir.nodes.items()):
        if node.op != "UNRESOLVED" or not node.origin_indices or not node.origin_rips:
            continue
        idx = int(node.origin_indices[0][1])
        rip = int(node.origin_rips[0])
        pos = positions.get(idx)
        if pos is None:
            continue
        dispatch_row = None
        distance = None
        for back in range(1, min(65, pos + 1)):
            row = rows[pos - back]
            mnem = str(row.get("mnem") or "").lower()
            next_rip = parse_int(row.get("next_rip"))
            if mnem == "jmp" and next_rip == rip:
                dispatch_row = row
                distance = back
                break
        if dispatch_row is None:
            continue
        live_regs = list(dict.fromkeys(rows[pos].get("read_regs") or []))
        first_reads = {}
        for register in live_regs:
            canonical = canonical_reg(register)
            written_before = False
            first = None
            for scan_row in rows[pos:pos + 65]:
                reads = {canonical_reg(x) for x in (scan_row.get("read_regs") or [])}
                writes = {canonical_reg(x) for x in (scan_row.get("written_regs") or [])}
                if canonical in reads and first is None:
                    first = {"index": int(scan_row.get("idx", -1)),
                             "rip": scan_row.get("rip"), "instruction": scan_row.get("ins"),
                             "written_before": written_before}
                    break
                if canonical in writes:
                    written_before = True
            first_reads[register] = first or {"index": None, "rip": None,
                                               "instruction": None, "written_before": written_before}
        reports.append({
            "kind": "DISPATCH_BOUNDARY_CARRY_CANDIDATE",
            "unresolved_node": nid,
            "entry_rip": f"0x{rip:X}",
            "entry_idx": idx,
            "dispatch_distance_rows": distance,
            "dispatch_row": {k: dispatch_row.get(k) for k in
                             ("idx", "rip", "next_rip", "ins", "mnem", "read_regs", "written_regs")},
            "entry_row": {k: rows[pos].get(k) for k in
                           ("idx", "rip", "ins", "mnem", "read_regs", "written_regs")},
            "dispatch_selector_registers": list(dispatch_row.get("read_regs") or []),
            "selector_semir_node": next((n for n in ir.nodes.values()
                                          if n.origin_indices and n.origin_indices[0][1] == int(dispatch_row.get("idx", -1))
                                          and n.op == "JUMP"), None).id if next((n for n in ir.nodes.values()
                                          if n.origin_indices and n.origin_indices[0][1] == int(dispatch_row.get("idx", -1))
                                          and n.op == "JUMP"), None) else None,
            "entry_live_registers": live_regs,
            "first_read_before_write": {reg: item["index"] for reg, item in first_reads.items()},
            "first_read_before_write_details": first_reads,
            "candidate_matches": [],
            "match_classification": "NO_MATCH",
            "reason": "OBSERVED_JUMP_NEXT_RIP_EQUALS_UNRESOLVED_ENTRY_RIP",
            "required_proof_to_promote": [
                "identify selector/value producer register before dispatch",
                "identify corresponding live-on-entry register/value at target",
                "prove no clobber/re-materialization across boundary",
            ],
            "status": "REPORT_ONLY_NO_ALIAS_INVENTED",
        })
    return reports


def semantic_recovery_pipeline(ir: SemanticIR, bounded: bool = False,
                               level: str = "full") -> dict[str, Any]:
    """Run the complete *report-safe* semantic recovery pipeline.

    The reducer's graph is append-only during lowering, so this pass records
    canonical views on nodes and only performs rewrites whose semantics are
    independent of the observed trace.  It intentionally does not infer PE,
    HTRACE, or RKTRACE equivalence.
    """
    if level not in RECOVERY_LEVELS:
        raise ValueError(f"invalid recovery level: {level}")
    meta: dict[str, Any] = {
        "recovery_level": level,
        "pipeline": [
            "location_erasure", "aliases_and_views", "modular_constants",
            "boolean_and_bit_tests", "bitselect_canonicalization", "affine_mba", "shift_counts",
            "flags", "cmov_select", "predicate_cse", "value_graph",
            "state_memory_provenance", "fingerprints", "io_signatures",
            "fixed_point_recanonicalization", "fnv_prime_factorization_diagnostics", "candidate_mining_stages",
        ],
        "proof_limitations": [], "location_erasure": [], "aliases": [],
        "value_views": [], "flags": [], "predicates": [], "state_slots": [],
        "memory_clusters": [], "packed_groups": [], "io_signature": {},
        "affine_nodes": [], "boolean_nodes": [], "known_bits": {},
        "structural_clusters": [], "semantic_clusters": [], "boolean_truth_tables": [],
        "zero_arity_gaps": [], "frame_boundary_loads": [], "shared_values": [],
        "state_analyzer_candidates": [],
        "state_predicates": [], "saved_predicate_slots": [],
        "rotate_nodes": [], "byte_fold_chains": [], "affine_relations": [],
        "dispatch_base_offset_nodes": [],
        "unresolved_root_classes": {}, "candidate_mining": {},
        "gs_loads": [], "base_offset_loads": [], "object_field_loads": [],
        "focus_0x142D91FC3": [],
        "flag_projection_diagnostics": [], "flag_projection_gaps": [],
        "rotate_diagnostics": [], "dispatch_boundary_gaps": [],
        "low8_dependency_views": [], "proven_byte_views": [],
        "serial_byte_state_chain_candidates": [], "serial_packed_word_rounds": [],
        "graph_invariant_failures": 0,
        "rotate_candidates": {},
        "fnv_factorizations": [], "fnv_partial_candidates": [], "fnv_diagnostics": {},
    }
    meta["graph_invariant_failures"] = len(ir.graph_invariant_failures())
    ir.assert_consistent()
    precanonical_roots = tuple(sorted(ir.roots))
    meta["candidate_mining"]["raw_seed_nodes"] = list(precanonical_roots)

    if level == "none":
        meta["proof_limitations"].append("Recovery disabled; lowering retained the complete proof-aware IR.")
        ir.recovery_metadata = meta
        return meta

    # Location erasure and copy/complement aliases are value views, not blind
    # node replacement.  This preserves physical provenance for the audit IR.
    for nid, node in sorted(ir.nodes.items()):
        if node.op in {"TRUNC8", "TRUNC16", "TRUNC32", "TRUNC64", "ZEXT", "SEXT", "ZEXT32", "COPY"} and node.args:
            source = ir.nodes.get(node.args[-1])
            if source is not None and source.width == node.width and not node.op.startswith("TRUNC"):
                ir.replace_uses(nid, node.args[-1])
                _record(meta, "aliases", {"node": nid, "kind": "IDENTITY_CAST_ELIMINATED", "source": node.args[-1]})
                meta.setdefault("graph_rewrites", 0)
                meta["graph_rewrites"] += 1
                continue
        loc = _node_location(node)
        if loc:
            node.metadata.setdefault("location_erased", True)
            node.metadata.setdefault("location_key", loc)
            _record(meta, "location_erasure", {"node": nid, "location": loc})
        if node.op in {"COPY", "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT", "SEXT", "ZEXT32"} and node.args:
            src = node.args[-1]
            node.metadata.setdefault("value_view", "copy" if node.op == "COPY" else node.op.lower())
            view = {"node": nid, "kind": "COPY_ALIAS", "source": src, "proof": node.proof}
            _record(meta, "aliases", view)
            _record(meta, "value_views", view)
        if node.op == "NOT" and node.args:
            view = {"node": nid, "kind": "COMPLEMENT_ALIAS", "source": node.args[0], "proof": node.proof}
            _record(meta, "aliases", view)
            _record(meta, "value_views", view)

        if node.op == "CONST":
            node.metadata.setdefault("modulus", 1 << min(max(node.width, 1), 64))
            node.metadata.setdefault("width_aware", True)
        if node.op in {"SHL", "LSHR", "ASHR", "ROL", "ROR"} and len(node.args) >= 2:
            count = _const_node_value(ir, node.args[1])
            if count is not None:
                modulus = max(1, min(64, node.width))
                node.metadata["x86_shift_count"] = int(count) % modulus
                node.metadata["shift_count_modulo"] = modulus
        if node.op in {"AND", "OR", "XOR", "XNOR", "SUB", "ADD", "MUL"}:
            node.metadata.setdefault("modulus", 1 << min(max(node.width, 1), 64))
        if node.op == "MUL":
            node.metadata.setdefault("semantics", "fixed-width modular multiplication")
            node.metadata.setdefault("proof_basis", "SemIR width mask; no signed overflow inference")
        if node.op in {"AND", "OR", "XOR", "ADD", "MUL"} and len(node.args) == 2:
            node.metadata.setdefault("commutative_normal_form", tuple(sorted(node.args)))

        # Proven booleanization and bit-test facts are useful even where the
        # producer remains symbolic.
        if node.op in {"SETCC", "FLAGS_BITTEST"}:
            node.metadata["boolean_domain"] = (0, 1)
            _record(meta, "predicates", {"node": nid, "kind": "BOOLEAN", "proof": node.proof})
        if node.op == "FLAGS_BITTEST":
            node.metadata["bit_test_bool"] = True

    # These are graph transformations, not catalog annotations.  They run before
    # predicate and template recovery so all consumers see the canonical forms.
    # A bounded fixed point lets a low-byte/affine rewrite expose a boolean or
    # rotate that was hidden behind a later lowering operation.
    pass_metrics = []
    max_rounds = max(1, int(os.environ.get("V18_FIXED_POINT_ROUNDS", os.environ.get("V16_FIXED_POINT_ROUNDS", os.environ.get("V14_FIXED_POINT_ROUNDS", "12")))))
    for round_no in range(max_rounds):
        epoch_before = ir.rewrite_epoch
        round_passes: dict[str, Any] = {}

        def run_counted(name: str, fn) -> int:
            before_epoch = ir.rewrite_epoch
            before_rewrites = int(ir.rewrite_stats.get("graph_rewrites", 0))
            result = fn() or 0
            round_passes[name] = {
                "reported_changes": int(result),
                "rewrite_epoch_delta": ir.rewrite_epoch - before_epoch,
                "graph_rewrite_delta": int(ir.rewrite_stats.get("graph_rewrites", 0)) - before_rewrites,
            }
            return int(result)

        changes = 0
        changes += run_counted("low8", lambda: _canonicalize_low8(ir, meta))
        changes += run_counted("shifts", lambda: _canonicalize_shifts(ir, meta))
        changes += run_counted("bitvector_boolean", lambda: _canonicalize_bitvector_boolean(ir, meta))
        changes += run_counted("affine", lambda: _canonicalize_affine(ir, meta))
        changes += run_counted("dynamic_rotate", lambda: _canonicalize_dynamic_rotates(ir, meta))
        changes += run_counted("post_affine_demorgan_rotate",
                               lambda: _canonicalize_post_affine_demorgan_rotates(ir, meta))

        before_epoch = ir.rewrite_epoch
        _canonicalize_bool_roots(ir, meta)
        round_passes["bool_roots"] = {"rewrite_epoch_delta": ir.rewrite_epoch - before_epoch}

        before_epoch = ir.rewrite_epoch
        _propagate_domains(ir, meta)
        round_passes["domains"] = {"rewrite_epoch_delta": ir.rewrite_epoch - before_epoch}

        ir._leaf_bits_cache.clear()
        ir._leaf_cache_keep = None
        before_epoch = ir.rewrite_epoch
        before_rewrites = int(ir.rewrite_stats.get("graph_rewrites", 0))
        _canonicalize_small_booleans(ir, meta)
        round_passes["small_booleans"] = {
            "rewrite_epoch_delta": ir.rewrite_epoch - before_epoch,
            "graph_rewrite_delta": int(ir.rewrite_stats.get("graph_rewrites", 0)) - before_rewrites,
        }

        graph_changed = ir.rewrite_epoch != epoch_before
        if graph_changed:
            ir.assert_consistent()
        pass_metrics.append({
            "round": round_no + 1,
            "changes": changes,
            "graph_changed": graph_changed,
            "rewrite_epoch_start": epoch_before,
            "rewrite_epoch_end": ir.rewrite_epoch,
            "passes": round_passes,
        })
        if not graph_changed:
            break
    meta["fixed_point_passes"] = pass_metrics
    meta["fixed_point_rounds_used"] = len(pass_metrics)
    meta["fixed_point_converged"] = bool(pass_metrics and not pass_metrics[-1]["graph_changed"])
    meta["fixed_point_budget"] = max_rounds
    meta["fixed_point_budget_exhausted"] = bool(
        len(pass_metrics) == max_rounds and pass_metrics and pass_metrics[-1]["graph_changed"]
    )
    if meta["fixed_point_budget_exhausted"]:
        meta.setdefault("proof_limitations", []).append(
            "FIXED_POINT_BUDGET_EXHAUSTED: the last canonicalization round still changed the graph."
        )

    # Byte recovery is deliberately staged: suffix syntax -> proven low8 demand
    # -> byte view -> serial state-chain report.  No analyzer semantics are
    # promoted from these reports.
    _low8_dependency_views(ir, meta)
    meta["byte_fold_chains"] = _byte_fold_groups(ir)
    meta["byte_fold_chain_candidates"] = _byte_fold_chain_candidates(ir)
    meta["serial_byte_state_chain_candidates"] = _serial_byte_state_chain_candidates(ir, meta)
    meta["serial_packed_word_rounds"] = _serial_packed_word_rounds(
        ir, meta["serial_byte_state_chain_candidates"]
    )
    meta["byte_recovery_summary"] = {
        "shifted_suffix_views": len(meta["shifted_suffix_views"]),
        "low8_dependency_views": len(meta["low8_dependency_views"]),
        "proven_byte_views": len(meta["proven_byte_views"]),
        "serial_chain_candidates": len(meta["serial_byte_state_chain_candidates"]),
        "serial_packed_word_links": len(meta["serial_packed_word_rounds"]),
        "legacy_byte_fold_groups": len(meta["byte_fold_chains"]),
        "legacy_byte_fold_chains": len(meta["byte_fold_chain_candidates"]),
    }
    meta["rotate_candidate_chains"] = _rotate_candidate_chains(ir, meta.get("rotate_candidates", {}))
    meta["byte_fold_candidate_views"] = {
        "shifted_suffix": meta.get("shifted_suffix_views", []),
        "low8_proven": meta.get("low8_dependency_views", []),
        "proven_bytes": meta.get("proven_byte_views", []),
        "legacy_low8_groups": meta["byte_fold_chains"],
        "legacy_chains": meta["byte_fold_chain_candidates"],
        "serial_state_chains": meta["serial_byte_state_chain_candidates"],
        "packed_rounds": meta["serial_packed_word_rounds"],
    }
    for relation_id, relation in sorted((nid, n) for nid, n in ir.nodes.items() if n.op == "AFFINE"):
        terms = relation.metadata.get("terms") or []
        if len(terms) == 1 and relation.metadata.get("bias", 0) is not None:
            term = terms[0]
            meta["affine_relations"].append({"node": relation_id, "value": term["node"],
                                               "coefficient": term["coefficient"],
                                               "bias": relation.metadata.get("bias", 0),
                                               "cse_key": (term["node"], term["coefficient"], relation.metadata.get("bias", 0)),
                                                "width": relation.width})
    # Global relation recovery is deliberately pairwise and modular.  It only
    # reports relations whose normalized support is identical, never inventing
    # a state value or rewriting TRACE_ONLY inputs.
    # V17/V16: bucket by normalized support *before* pairwise comparison.  V15
    # compared every affine-looking node with every earlier node and only then
    # rejected mismatched support, turning a report-only stage into O(N^2).
    affine_groups: dict[tuple[int, tuple[int, ...]], list[tuple[int, tuple[tuple[int, int], ...], int]]] = defaultdict(list)
    affine_relation_memo: dict[tuple[int, int], tuple[dict[int, int], int, bool] | None] = {}
    for nid, node in ir.nodes.items():
        part = _affine_term(ir, nid, node.width, affine_relation_memo)
        if part is None:
            continue
        terms, bias, _barrier = part
        modulus = 1 << min(max(node.width, 1), 64)
        support = tuple(sorted((int(k), int(v) % modulus) for k, v in terms.items() if v % modulus))
        if not support:
            continue
        signature = (node.width, tuple(k for k, _ in support))
        affine_groups[signature].append((nid, support, bias % modulus))
    affine_pair_checks = 0
    for (width, _signature), rows in affine_groups.items():
        if len(rows) < 2:
            continue
        modulus = 1 << min(max(width, 1), 64)
        for i, (v2, support2, bias2) in enumerate(rows):
            for v1, support1, bias1 in rows[:i]:
                affine_pair_checks += 1
                coeff = _modular_multiplier(support1, support2, modulus)
                if coeff is None:
                    continue
                constant = (bias2 - coeff * bias1) % modulus
                meta["affine_relations"].append({"relation": "V2=K*V1+C", "v1": v1, "v2": v2,
                                                  "coefficient": coeff, "constant": constant,
                                                  "width": width, "normalized_support": list(support1),
                                                  "proof": "ALGEBRAIC_PROVEN"})
    meta["affine_relation_metrics"] = {
        "groups": len(affine_groups),
        "multi_member_groups": sum(len(rows) > 1 for rows in affine_groups.values()),
        "pair_checks": affine_pair_checks,
        "memo_entries": len(affine_relation_memo),
    }

    # Safe algebraic annotations.  DeMorgan is already canonicalized by make;
    # affine/factorization is retained as supporting provenance.
    for nid, node in sorted(ir.nodes.items()):
        if node.op == "NOT" and node.args:
            child = ir.nodes.get(node.args[0])
            if child and child.op in {"AND", "OR"}:
                node.metadata["demorgan_normal_form"] = True
        if node.op in {"ADD", "MUL"} and all(ir.nodes.get(a) and ir.nodes[a].proof in {"STATIC_PROVEN", "ALGEBRAIC_PROVEN"} for a in node.args):
            node.metadata["affine_or_factorized"] = True
            node.metadata["factorization_proof"] = "ALGEBRAIC_PROVEN"

    # Canonicalize CMOV into SELECT with explicit false/true operand order.  The
    # assembly destination is the false arm and the source is the true arm.
    for nid, node in sorted(ir.nodes.items()):
        if node.op == "CMOVCC" and len(node.args) >= 3:
            new_args = (node.args[0], node.args[1], node.args[-1])
            ir._rewrite_node(nid, op="SELECT", args=new_args, reason="cmov_to_select")
            node = ir.nodes[nid]
            node.metadata.update({"canonical": "CMOV_SELECT", "predicate": node.args[-1],
                                  "predicate_polarity": "true_selects_source",
                                  "predicate_condition": _jcc_mnemonic(node) if node.text else "cmovcc",
                                  "false_value": node.args[0], "true_value": node.args[1]})
            _record(meta, "predicates", {"node": nid, "kind": "SELECT", "proof": node.proof})

    # Flags are represented as producer chains.  SAVE/RESTORE are canonical
    # state operations; a restore with no users is explicitly dead.
    for nid, node in sorted(ir.nodes.items()):
        if node.op in {"FLAGS", "FLAGS_BITTEST", "FLAGS_LOGIC", "FLAGS_SHIFT", "MACRO_FLAGS", "UNKNOWN_FLAGS"}:
            node.metadata.setdefault("flags_producer", True)
            _record(meta, "flags", {"node": nid, "op": node.op, "proof": node.proof})
    _canonicalize_flag_state(ir, meta)
    _canonicalize_memory_semantics(ir, meta)
    _canonicalize_state_semantics(ir, meta)
    # V18: exact common-factor rendering only.  This deliberately does not
    # identify an FNV hash or merge structurally similar memory values.
    _annotate_fnv_linear_combos(ir, meta)
    _fnv_aggressive_diagnostics(ir, meta)
    # Wrappers may have been created during lowering rather than by the post-pass.
    # Count the actual final semantic surface, not only post-pass mutations.
    seen_gs = {int(item.get("node")) for item in meta.get("gs_loads", []) if isinstance(item, dict) and item.get("node") is not None}
    seen_base = {int(item.get("node")) for item in meta.get("base_offset_loads", []) if isinstance(item, dict) and item.get("node") is not None}
    for nid, n in ir.nodes.items():
        if n.op == "GS_LOAD64" and nid not in seen_gs:
            meta["gs_loads"].append({"node": nid, "segment": "GS", "offset": n.metadata.get("offset"), "proof": n.proof})
            seen_gs.add(nid)
        elif n.op in {"BASE_OFFSET_LOAD32", "BASE_OFFSET_LOAD64"} and nid not in seen_base:
            meta["base_offset_loads"].append({"node": nid, "width": n.width, "base": n.metadata.get("base_reg"),
                                              "offset": n.metadata.get("field_offset"), "proof": n.proof})
            seen_base.add(nid)
    ir._reindex_semantic_ir()
    ir.assert_consistent()
    meta["graph_invariant_failures"] = len(ir.graph_invariant_failures())
    meta["graph_rewrite_metrics"] = dict(ir.rewrite_stats)
    duplicate_buckets = defaultdict(list)
    for nid, node in ir.nodes.items():
        if not node.metadata.get("canonical_dead") and node.op not in {"CONST", "INPUT"}:
            duplicate_buckets[ir.semantic_key(nid)].append(nid)
    duplicates = [(key, ids) for key, ids in duplicate_buckets.items() if len(ids) > 1]
    meta["graph_rewrite_metrics"].update({
        "graph_cache_collision_events_cumulative": int(ir.rewrite_stats.get("graph_cache_collisions", 0)),
        "graph_cache_duplicate_keys_current": len(duplicates),
        "graph_cache_duplicate_nodes_current": sum(len(ids) - 1 for _, ids in duplicates),
        "graph_cache_duplicate_samples": [{
            "semantic_key_hash": hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:24],
            "op": key[0] if key else None, "width": key[1] if len(key) > 1 else None,
            "arg_ids": list(key[5])[:16] if len(key) > 5 and isinstance(key[5], tuple) else [],
            "payload_summary": repr(key[-1])[:512] if key else "",
            "canonical_node": ids[0], "duplicate_nodes": ids[1:8],
        } for key, ids in duplicates[:32]],
        "graph_reindex_count": int(ir.rewrite_stats.get("graph_reindex_count", 0)),
        "graph_rewrite_batches": int(ir.rewrite_stats.get("graph_rewrite_batches", 0)),
        "reindexes_per_batch": int(ir.rewrite_stats.get("graph_reindex_count", 0)) / max(1, int(ir.rewrite_stats.get("graph_rewrite_batches", 0))),
    })

    if level == "canonical":
        ir.recovery_metadata = meta
        return meta

    # Fingerprinting every node recursively is useful for small functions, but
    # it retains a large cache and materializes several node-to-list indexes.
    # Frame 3 has a large faithful graph even after repeat folding.  Keep that
    # graph (and therefore all value/control dependencies) intact and emit a
    # bounded recovery summary instead of risking an OOM in report-only work.
    # Predicate CSE and bundle metadata use semantic fingerprints, not IDs.
    fast_structural, fast_semantic = _fast_seed_fingerprints(ir)

    def fingerprint(nid: int, semantic: bool) -> str:
        return (fast_semantic if semantic else fast_structural).get(nid, f"missing:{nid}")

    predicate_buckets: dict[str, list[int]] = defaultdict(list)
    for nid, node in sorted(ir.nodes.items()):
        if node.op in {"JCC", "SETCC", "SELECT"} and node.args:
            fp = fingerprint(node.args[-1], semantic=True)
            predicate_buckets[fp].append(nid)
    users_by_pred: dict[int, list[int]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        if node.op in {"JCC", "SETCC", "SELECT"} and node.args:
            users_by_pred[node.args[-1]].append(nid)
    for fp, ids in predicate_buckets.items():
        for nid in ids:
            ir.nodes[nid].metadata.update({"predicate_fingerprint": fp, "predicate_cse_group": fp[:12]})
        if len(ids) > 1:
            consumers = sorted({consumer for nid in ids for consumer in users_by_pred.get(nid, [])} | set(ids))
            _record(meta, "predicates", {"kind": "PREDICATE_BUNDLE", "fingerprint": fp,
                                         "count": len(ids), "representatives": ids[:8],
                                         "consumer_count": len(consumers)})
            for nid in ids:
                ir.nodes[nid].metadata["consumer_count"] = len(consumers)
                ir.nodes[nid].metadata["consumer_list"] = consumers[:8]

    if level == "predicates":
        ir.recovery_metadata = meta
        return meta

    # Fanout, packed fields, finite domains, and loop carry are graph facts.
    fanout = Counter(a for node in ir.nodes.values() for a in node.args)
    for nid, count in fanout.items():
        if nid in ir.nodes:
            ir.nodes[nid].metadata["fanout"] = count

    consumers_by_node: dict[int, list[int]] = defaultdict(list)
    for user, node in ir.nodes.items():
        for arg in node.args:
            consumers_by_node[arg].append(user)
    source_row_positions = ({int(row.get("idx", -1)): pos for pos, row in enumerate(ir.source_rows)}
                            if ir.source_rows else {})
    for nid, node in sorted(ir.nodes.items()):
        if node.op in {"ADD", "SUB", "MUL", "AND", "OR", "XOR", "NOT", "NEG"} and not node.args:
            rec = {"node": nid, "rip": f"0x{node.origin_rips[0]:X}" if node.origin_rips else None,
                    "instruction": node.text, "read_regs": list(node.metadata.get("read_regs", [])),
                   "writes": list(node.metadata.get("writes", [])),
                   "consumers": [{"node": consumer, "rip": f"0x{ir.nodes[consumer].origin_rips[0]:X}" if ir.nodes.get(consumer) and ir.nodes[consumer].origin_rips else None}
                                 for consumer in consumers_by_node.get(nid, [])]}
            source_idx = node.origin_indices[0][1] if node.origin_indices else None
            if source_idx is not None and ir.source_rows:
                pos = source_row_positions.get(int(source_idx))
                if pos is not None:
                    def row_summary(row):
                        return {key: row.get(key) for key in ("idx", "tid", "rip", "ins", "mnem", "read_regs", "written_regs", "changed_regs")}
                    rec["source_row"] = row_summary(ir.source_rows[pos])
                    rec["previous_row"] = row_summary(ir.source_rows[pos - 1]) if pos else None
                    rec["next_row"] = row_summary(ir.source_rows[pos + 1]) if pos + 1 < len(ir.source_rows) else None
                    rec["previous_rows"] = [row_summary(ir.source_rows[x]) for x in range(max(0, pos - 5), pos)]
                    rec["next_rows"] = [row_summary(ir.source_rows[x]) for x in range(pos + 1, min(len(ir.source_rows), pos + 6))]
                    if node.origin_rips and node.origin_rips[0] == 0x142D07ACD:
                        rec["target_gap"] = "0x142D07ACD"
            _add_zero_arity_gap(meta, rec)
        if node.op == "FRAME_BOUNDARY_LOAD":
            fp = hashlib.sha256(repr((node.op, node.width, tuple(fast_semantic.get(a, a) for a in node.args))).encode("utf-8")).hexdigest()[:16]
            node.metadata["boundary_load_fingerprint"] = fp
            _record(meta, "frame_boundary_loads", {"node": nid, "fingerprint": fp,
                                                    "consumers": consumers_by_node.get(nid, [])[:8]})
    for nid, node in sorted(ir.nodes.items()):
        if node.op == "LOOP_CARRY":
            node.metadata["provenance_kind"] = "LOOP_CARRY"
        if node.domain:
            node.metadata["finite_domain"] = list(node.domain)
        if "known_zero" in node.metadata or "known_one" in node.metadata:
            meta["known_bits"][str(nid)] = {
                "known_zero": node.metadata.get("known_zero", 0),
                "known_one": node.metadata.get("known_one", 0),
            }
        if node.width in {8, 16, 32} and node.op in {
            "WRITE_LOW8", "WRITE_LOW16", "WRITE_LOW32",
            "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT32",
        }:
            node.metadata["packed_value_view"] = True
            _record(meta, "packed_groups", {"node": nid, "width": node.width,
                                             "source": node.args[0] if node.args else None,
                                             "view": node.op})

        # SHR followed by a mask is a packed-field view of one source word,
        # not an unrelated pair of arithmetic expressions.
        if node.op == "AND" and len(node.args) == 2:
            shift_id = next((a for a in node.args if ir.nodes.get(a) and ir.nodes[a].op in {"LSHR", "SHR"}), None)
            mask_id = next((a for a in node.args if _const_node_value(ir, a) is not None), None)
            if shift_id is not None and mask_id is not None:
                shift = ir.nodes[shift_id]
                node.metadata["packed_field_view"] = True
                node.metadata["packed_source"] = shift.args[0] if shift.args else None
                node.metadata["packed_shift"] = _const_node_value(ir, shift.args[1]) if len(shift.args) > 1 else None
                node.metadata["packed_mask"] = _const_node_value(ir, mask_id)
                _record(meta, "packed_groups", {
                    "node": nid, "width": node.width,
                    "source": node.metadata["packed_source"], "view": "SHIFT_MASK",
                    "shift": node.metadata["packed_shift"], "mask": node.metadata["packed_mask"],
                })

    packed_by_source: dict[int, list[int]] = defaultdict(list)
    for item in meta["packed_groups"]:
        if item["source"] is not None:
            packed_by_source[int(item["source"])].append(int(item["node"]))
    meta["packed_groups"] = [
        {"kind": "PACKED_WORD_DECOMPOSE", "source": source, "views": views,
         "view_nodes": [{"node": n, "op": ir.nodes[n].op, "width": ir.nodes[n].width,
                         "view": ("SHIFT_MASK" if ir.nodes[n].metadata.get("packed_field_view") else ir.nodes[n].op),
                         "shift": ir.nodes[n].metadata.get("packed_shift"),
                         "mask": ir.nodes[n].metadata.get("packed_mask")}
                        for n in views],
         "view_kinds": sorted({"SHIFT_MASK" if ir.nodes[n].metadata.get("packed_field_view") else ir.nodes[n].op for n in views})}
        for source, views in sorted(packed_by_source.items())
    ]

    slots: dict[str, list[int]] = defaultdict(list)
    for nid, node in ir.nodes.items():
        if node.memory_identity:
            key = repr(node.memory_identity.base_key())
            slots[key].append(nid)
            node.metadata["state_slot_provenance"] = key
    meta["state_slots"] = [{"slot": k, "count": len(v), "representatives": v[:8]} for k, v in sorted(slots.items())]
    # Bounded, proof-carrying state surfaces used by downstream analysis.
    pred_ops = {"BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE", "GS_FIELD_ZERO_TEST64", "GS_FIELD_SIGN_TEST64", "HIGH32_ZERO_GUARD", "SIGN_TEST_PREDICATE", "PARITY_LOW8_PREDICATE", "CMP_CF_PREDICATE", "CMP_OF_PREDICATE"}
    meta["state_predicates"] = []
    saved_predicate_slots = [n for n, x in ir.nodes.items()
                             if x.op == "SAVE_PREDICATE_FLAGS" and x.metadata.get("live_flag_bits")]
    for nid, node in sorted(ir.nodes.items()):
        if node.op not in pred_ops:
            continue
        uses = consumers_by_node.get(nid, [])
        meta["state_predicates"].append({
            "node": nid, "kind": node.op, "width": node.width,
            "producer": node.metadata.get("source_flags"),
            "inputs": list(node.args[:8]), "consumers": uses[:16],
            "fanout": len(uses), "proof": node.proof,
            "saved_slots": saved_predicate_slots,
            "source_form": node.metadata.get("source_form"),
            "bit": node.metadata.get("bit"), "test_width": node.metadata.get("test_width"),
        })
    for item in meta["state_slots"]:
        key = item["slot"]
        ids = slots.get(key, [])
        item.update({
            "producer": next((n for n in ids if ir.nodes[n].op in {"MEMDEF", "STORE_EXT"}), None),
            "inputs": sorted({a for n in ids for a in ir.nodes[n].args})[:16],
            "consumers": sorted({u for n in ids for u in consumers_by_node.get(n, [])})[:16],
            "fanout": sum(len(consumers_by_node.get(n, [])) for n in ids),
            "proof": min((ir.nodes[n].proof for n in ids), key=lambda p: PROOF_RANK.get(p, 0), default="UNKNOWN"),
        })
    meta["packed_word_decompose"] = meta["packed_groups"]
    zero_arity_groups = list(meta.pop("_zero_arity_gap_groups", {}).values())
    for item in zero_arity_groups:
        item.pop("_consumer_keys", None)
        item["consumers"] = item["consumer_samples"]
    meta["zero_arity_gaps"] = zero_arity_groups
    meta["memory_clusters"] = _memory_clusters(ir)
    # Mine both physical/structural and semantic templates.  A semantic cluster
    # deliberately ignores node IDs and locations; structural clusters retain
    # operation shape and width, making the distinction auditable.
    structural_buckets: dict[str, list[int]] = defaultdict(list)
    semantic_buckets: dict[str, list[int]] = defaultdict(list)
    reachable = sorted(ir.reachable())
    unresolved = Counter(_classify_unresolved(ir, nid) for nid in reachable
                         if ir.nodes[nid].op == "UNRESOLVED")
    meta["unresolved_root_classes"] = dict(unresolved)
    unresolved_nodes = [nid for nid in reachable if ir.nodes[nid].op == "UNRESOLVED"]
    unresolved_rips = {rip for nid in unresolved_nodes for rip in ir.nodes[nid].origin_rips}
    meta["gap_metrics"] = {
        "logical_unresolved_roots": len(unresolved_nodes),
        "physical_unresolved_origins": len(unresolved_rips),
        "raw_reachable_unresolved_nodes": len(unresolved_nodes),
        "logical_unresolved_root_classes": sum(unresolved.values()),
        "logical_zero_arity_groups": len(meta.get("zero_arity_gaps", [])),
        "physical_zero_arity_origins": len({g.get("source_rip") for g in meta.get("zero_arity_gaps", [])}),
        "metric_definitions": {"logical": "SemIR nodes/groups", "physical": "unique source RIPs"},
    }
    meta["dispatch_boundary_gaps"] = _dispatch_boundary_gap_reports(ir)
    seeds = set(ir.roots)
    seeds.update(node.args[-1] for node in ir.nodes.values()
                 if node.op in {"JCC", "SETCC", "SELECT"} and node.args)
    seeds.update(d.node_id for d in ir.memory_defs)
    seeds.update(nid for nid in reachable if ir.nodes[nid].op in {"STORE_EXT", "CALL", "RETURN"})
    seeds = sorted(seeds & set(reachable))
    raw_seeds = sorted(set(ir.roots) & set(reachable))
    for nid in seeds:
        structural_buckets[fingerprint(nid, semantic=False)].append(nid)
        semantic_buckets[fingerprint(nid, semantic=True)].append(nid)
    input_names_cache: dict[int, list[str]] = {}

    def cluster_rows(buckets: dict[str, list[int]]) -> list[dict[str, Any]]:
        rows = []
        for key, ids in buckets.items():
            if len(ids) < 2:
                continue
            leaves_set: set[str] = set()
            for nid in ids:
                names = input_names_cache.get(nid)
                if names is None:
                    names = _input_names_for_nodes(ir, (nid,))
                    input_names_cache[nid] = names
                leaves_set.update(names)
            leaves = sorted(leaves_set)
            outputs = sorted({ir.nodes[nid].op for nid in ids})
            rows.append({"fingerprint": key, "count": len(ids), "representatives": ids[:8],
                         "io_signature": {"inputs": leaves, "outputs": outputs}})
        return rows
    meta["structural_clusters"] = cluster_rows(structural_buckets)
    meta["semantic_clusters"] = cluster_rows(semantic_buckets)

    structural = {str(nid): fingerprint(nid, semantic=False) for nid in seeds}
    semantic = {str(nid): fingerprint(nid, semantic=True) for nid in seeds}
    meta["fingerprints"] = {"structural_alpha": structural, "semantic_alpha": semantic}
    inputs = sorted(node_input_name(ir.nodes[n]) for n in ir.leaves(next(iter(ir.roots), 0)) if n in ir.nodes) if ir.roots else []
    outputs = sorted(ir.nodes[n].op for n in ir.roots if n in ir.nodes)
    meta["io_signature"] = {"inputs": inputs, "outputs": outputs, "root_count": len(ir.roots)}
    meta["fanout_nodes"] = sum(1 for count in fanout.values() if count > 1)
    meta["fingerprint_seed_count"] = len(seeds)
    meta["template_fingerprint"] = hashlib.sha256(repr((sorted(structural.values()), sorted(semantic.values()))).encode()).hexdigest()[:24]
    meta["graph_cluster_key"] = meta["template_fingerprint"]
    if level == "templates":
        meta["candidate_mining"] = {
            "skipped": True,
            "reason": "RECOVERY_LEVEL_TEMPLATES_STOPS_BEFORE_OVERLAP_AND_STATE_ANALYZER_MINING",
            "normalized_seed_count": len(seeds),
        }
        ir.recovery_metadata = meta
        return meta
    overlap_groups = Counter(fingerprint(nid, semantic=False) for nid in seeds)
    maximal_regions = Counter(ir.nodes[nid].region or "unscoped" for nid in seeds)
    meta["candidate_mining"] = {
        "raw_seeds": {"count": len(precanonical_roots), "nodes": list(precanonical_roots)[:32]},
        "raw_seed_nodes": list(precanonical_roots),
        "normalized_seeds": {"count": len(seeds), "nodes": seeds[:32]},
        "overlap_groups": {key: count for key, count in overlap_groups.items() if count > 1},
        "maximal_regions": dict(maximal_regions),
        "structural_families": len(meta["structural_clusters"]),
        "semantic_families": len(meta["semantic_clusters"]),
        "recomputed_after_canonicalization": True,
    }
    threshold = float(os.environ.get("V18_OVERLAP_THRESHOLD", os.environ.get("V16_OVERLAP_THRESHOLD", os.environ.get("V14_OVERLAP_THRESHOLD", os.environ.get("V12_OVERLAP_THRESHOLD", "0.5")))))
    slice_nodes = max(1, int(os.environ.get("V18_FORWARD_SLICE_NODES", os.environ.get("V16_FORWARD_SLICE_NODES", os.environ.get("V14_FORWARD_SLICE_NODES", os.environ.get("V12_FORWARD_SLICE_NODES", "256"))))))
    slice_depth = max(1, int(os.environ.get("V18_FORWARD_SLICE_DEPTH", os.environ.get("V16_FORWARD_SLICE_DEPTH", os.environ.get("V14_FORWARD_SLICE_DEPTH", os.environ.get("V12_FORWARD_SLICE_DEPTH", "32"))))))
    backward_nodes = (max(slice_nodes, int(os.environ.get("V18_BACKWARD_SLICE_NODES", os.environ.get("V16_BACKWARD_SLICE_NODES", "1024"))))
                      if bounded else None)
    backward_depth = (max(slice_depth, int(os.environ.get("V18_BACKWARD_SLICE_DEPTH", os.environ.get("V16_BACKWARD_SLICE_DEPTH", "64"))))
                      if bounded else None)
    candidate_sets = {
        nid: (_subgraph_nodes(ir, nid, max_nodes=backward_nodes, max_depth=backward_depth)
              | _bounded_forward_slice(ir, (nid,), slice_nodes, slice_depth, users=consumers_by_node))
        for nid in seeds
    }

    # Exact Jaccard overlap without allocating A|B and A&B for every seed pair.
    # Only pairs sharing at least one graph node are considered; all others have
    # overlap zero by definition.
    membership: dict[int, list[int]] = defaultdict(list)
    for seed, members in candidate_sets.items():
        for member in members:
            membership[member].append(seed)
    intersection_counts: Counter = Counter()
    for member_seeds in membership.values():
        if len(member_seeds) < 2:
            continue
        unique_seeds = sorted(set(member_seeds))
        for pos, left in enumerate(unique_seeds):
            for right in unique_seeds[pos + 1:]:
                intersection_counts[(left, right)] += 1
    edges = {nid: [] for nid in seeds}
    for (left, right), intersection in intersection_counts.items():
        union = len(candidate_sets[left]) + len(candidate_sets[right]) - int(intersection)
        overlap = int(intersection) / union if union else 0.0
        if overlap >= threshold:
            edges[left].append(right)
            edges[right].append(left)
    components = []
    unseen = set(seeds)
    while unseen:
        root = min(unseen)
        component, queue = [], [root]
        unseen.remove(root)
        while queue:
            item = queue.pop()
            component.append(item)
            for nxt in edges[item]:
                if nxt in unseen:
                    unseen.remove(nxt)
                    queue.append(nxt)
        components.append(sorted(component))
    meta["candidate_mining"].update({"candidate_sets": {str(k): sorted(v)[:slice_nodes] for k, v in candidate_sets.items()},
                                      "forward_slice_stop_ops": ["LOOP_CARRY", "CALL", "RETURN", "STORE_EXT"],
                                      "forward_slice_nodes": slice_nodes, "forward_slice_depth": slice_depth,
                                      "backward_slice_nodes": backward_nodes, "backward_slice_depth": backward_depth,
                                      "bounded_recovery": bounded,
                                      "overlap_pair_candidates": len(intersection_counts),
                                      "overlap_threshold": threshold, "overlap_edges": sum(map(len, edges.values())) // 2,
                                      "connected_components": components,
                                      "maximal_observable_regions": [max(c, key=lambda n: len(candidate_sets[n])) for c in components]})
    meta["candidate_mining"]["family_metrics"] = {
        "structural": {"families": len(meta["structural_clusters"]), "members": sum(len(x["representatives"]) for x in meta["structural_clusters"])},
        "semantic": {"families": len(meta["semantic_clusters"]), "members": sum(len(x["representatives"]) for x in meta["semantic_clusters"])},
        "candidate_sets": len(candidate_sets), "components": len(components),
        "maximal_regions": len(meta["candidate_mining"]["maximal_observable_regions"]),
    }
    hidden_aliases = sum(1 for item in meta["aliases"] if item.get("kind") in {"COPY_ALIAS", "COMPLEMENT_ALIAS"})
    fanout_histogram = Counter(min(int(count), 64) for count in fanout.values() if count >= 2)
    fanout_top = sorted(((int(count), int(nid)) for nid, count in fanout.items() if count >= 2), reverse=True)[:128]
    meta["logical_graph_summary"] = {
        "physical_slots": len(meta["state_slots"]),
        "aliases_hidden_in_compact": hidden_aliases,
        "value_views": len(meta["value_views"]),
        "shared_values": sum(1 for count in fanout.values() if count >= 2),
        "shared_predicates": sum(1 for item in meta["predicates"] if item.get("kind") == "PREDICATE_BUNDLE"),
        "fanout_counts": {str(nid): count for count, nid in fanout_top},
        "fanout_histogram": {str(k): v for k, v in sorted(fanout_histogram.items())},
        "fingerprint_seeds": len(seeds),
        "clusters": len(meta["semantic_clusters"]),
    }
    ir.recovery_metadata = meta
    meta["state_analyzer_candidates"] = mine_state_analyzer_candidates(ir, fanout, consumers_by_node, fast_structural, fast_semantic)
    overlap_counts = Counter()
    for candidate in meta["state_analyzer_candidates"]:
        for overlap in candidate.get("serial_byte_subchains", []):
            nodes = overlap.get("overlap_nodes", [])
            if nodes and len(nodes) <= 2:
                cls = "LOCAL"
            elif nodes:
                cls = "REGIONAL"
            else:
                cls = "TRANSITIVE_ONLY"
            overlap["overlap_classification"] = cls
            overlap_counts[f"state_analyzers_with_{cls.lower()}_serial_chain"] += 1
    meta["state_analyzer_overlap_classifications"] = dict(overlap_counts)
    meta["candidate_mining"]["unique_analyzers_with_local_serial_chain"] = sum(
        bool(c.get("serial_byte_subchains")) and any(
            x.get("overlap_classification") == "LOCAL" for x in c.get("serial_byte_subchains", []))
        for c in meta["state_analyzer_candidates"])
    meta["candidate_mining"]["unique_analyzers_with_regional_serial_chain"] = sum(
        bool(c.get("serial_byte_subchains")) and any(
            x.get("overlap_classification") == "REGIONAL" for x in c.get("serial_byte_subchains", []))
        for c in meta["state_analyzer_candidates"])
    meta["candidate_mining"]["regional_serial_chain_associations"] = overlap_counts.get(
        "state_analyzers_with_regional_serial_chain", 0)
    meta["candidate_mining"]["state_analyzer_recomputed_after_byte_recovery"] = True
    meta["candidate_mining"]["state_analyzer_candidate_count"] = len(meta["state_analyzer_candidates"])
    meta["candidate_mining"].update(meta.get("state_analyzer_overlap_classifications", {}))
    meta["candidate_mining"]["state_analyzer_candidates_with_serial_byte_subchains"] = sum(
        bool(item.get("serial_byte_subchains")) for item in meta["state_analyzer_candidates"]
    )
    meta["candidate_mining"]["state_analyzer_promotion_policy"] = "REPORT_ONLY_NO_STATE_ANALYZER_NODE"
    focus = []
    for nid, node in sorted(ir.nodes.items()):
        if 0x142D91FC3 not in node.origin_rips:
            continue
        chain = sorted(_subgraph_nodes(ir, nid))
        users = sorted(consumers_by_node.get(nid, []))
        focus.append({"node": nid, "op": node.op, "width": node.width,
                      "producer_chain": chain, "boundaries": sorted({ir.nodes[x].region or "unscoped" for x in chain}),
                      "consumers": users, "classification": _classify_unresolved(ir, nid) if node.op == "UNRESOLVED" else "MODELED_PRODUCER",
                      "status": "REPORTED_NO_SEMANTICS_INVENTED"})
    meta["focus_0x142D91FC3"] = focus
    meta["proof_limitations"].append("Affine normal forms preserve machine-width truncation barriers.")
    meta["proof_limitations"].append("MUL is modeled as unsigned bit-vector multiplication modulo 2^width; signedness is not inferred.")
    meta["proof_limitations"].append("HTRACE/RKTRACE equivalence is not inferred by this pipeline.")
    ir.recovery_metadata = meta
    return meta


class MemorySSA:
    def __init__(self, ir: SemanticIR, frame_id: int, image_base: int | None = None,
                 image_size: int | None = None, use_sink=None, retain_uses: bool = True):
        self.ir = ir
        self.frame_id = frame_id
        self.image_base = image_base
        self.image_size = image_size
        self.last_def_byte: dict[tuple, MemoryDef] = {}
        self.versions: Counter = Counter()
        self.stats: Counter = Counter()
        self.uses: list[MemoryUse] = []
        self.use_sink = use_sink
        self.retain_uses = retain_uses

    def classify(self, row: dict, mem: dict, version: int | None = None) -> MemoryIdentity:
        segment = str(mem.get("segment") or mem.get("seg") or "").upper()
        offset = parse_int(mem.get("offset"))
        if segment == "GS" and offset is not None:
            # Segment-relative identity is not a linear EA.  Keep it distinct
            # without inventing the environmental GS base.
            return MemoryIdentity("GS_RELATIVE", frame=self.frame_id, address=offset, version=version)
        ea = parse_int(mem.get("ea"))
        if ea is None:
            return MemoryIdentity("UNKNOWN_MEMORY", frame=self.frame_id, version=version)
        try:
            rsp = parse_int((row.get("pre_regs") or {}).get("rsp"))
            if rsp is not None:
                off = signed64((ea - rsp) & MASK64)
                if -0x20000 <= off <= 0x20000:
                    return MemoryIdentity("FRAME_LOCAL", self.frame_id, off, version, ea)
        except Exception:
            pass
        if self.image_base is not None and self.image_size is not None and self.image_base <= ea < self.image_base + self.image_size:
            return MemoryIdentity("STATIC_IMAGE", address=ea, version=version)
        return MemoryIdentity("EXTERNAL_OBJECT", address=ea, version=version)

    @staticmethod
    def _byte_keys(identity: MemoryIdentity, size: int) -> list[tuple]:
        size = max(1, min(32, size))
        if identity.kind == "FRAME_LOCAL" and identity.slot is not None:
            return [(identity.kind, identity.frame, identity.slot + j) for j in range(size)]
        if identity.address is not None:
            return [(identity.kind, identity.address + j) for j in range(size)]
        return [(identity.kind, identity.frame, identity.slot, j) for j in range(size)]

    def _resolve_load(
        self,
        identity: MemoryIdentity,
        size: int,
        width: int,
        idx: int,
        rip: int,
        tid: int,
        region: str | None,
        observed: int | None = None,
        source: str = "instruction",
    ) -> int:
        defs_by_node: dict[int, MemoryDef] = {}
        for key in self._byte_keys(identity, size):
            mdef = self.last_def_byte.get(key)
            if mdef is not None:
                defs_by_node[mdef.node_id] = mdef
        defs = list(defs_by_node.values())
        if len(defs) == 1:
            mdef = defs[0]
            node_id = mdef.node_id
            self.stats["loads_single_reaching_def"] += 1
            resolution = "SINGLE_DEF"
        elif len(defs) > 1:
            node_id = self.ir.add(
                "MEM_INPUT", width, proof="TRACE_ONLY", text=f"mixed_mem_{identity.kind}",
                memory_identity=identity, origin_rips=(rip,), origin_indices=((tid, idx),), region=region,
                metadata={"reason": "multiple reaching byte defs"},
            )
            self.stats["loads_mixed_defs"] += 1
            resolution = "MIXED_DEF"
        else:
            node_id = self.ir.add(
                "MEM_INPUT", width, proof="TRACE_ONLY", observed_value=observed,
                text=f"mem_{identity.kind}", memory_identity=identity,
                origin_rips=(rip,), origin_indices=((tid, idx),), region=region,
            )
            self.stats["loads_live_on_entry"] += 1
            resolution = "LIVE_ON_ENTRY"

        use = MemoryUse(
            node_id=node_id,
            identity=identity,
            size=size,
            idx=idx,
            rip=rip,
            resolution=resolution,
            writer_nodes=tuple(d.node_id for d in defs),
            writer_indices=tuple(d.idx for d in defs),
            writer_rips=tuple(d.rip for d in defs),
            region=region,
            source=source,
        )
        self.stats["memory_uses"] += 1
        if self.use_sink is not None:
            self.use_sink(use)
        if self.retain_uses:
            self.uses.append(use)
        return node_id

    def load(self, row: dict, mem: dict, width: int, idx: int, rip: int, tid: int, region: str | None, source: str = "instruction") -> int:
        size = max(1, int(mem.get("size") or max(1, width // 8)))
        identity = self.classify(row, mem)
        observed = parse_int(mem.get("value") or mem.get("old"))
        node_id = self._resolve_load(identity, size, width, idx, rip, tid, region, observed, source)
        # Keep structured addressing provenance on the logical load.  Compact
        # rows intentionally retain these keys so GS/object recovery can run
        # after MemorySSA resolution rather than guessing from an EA.
        node = self.ir.nodes.get(node_id)
        if node is not None:
            details = node.metadata if isinstance(node.metadata, dict) else {}
            for key in ("segment", "seg", "offset", "base", "base_reg", "object_base", "index", "scale", "syntax_correlated", "syntax_proof"):
                if key in mem:
                    details[key] = mem[key]
                elif key in row and key not in details:
                    details[key] = row[key]
            syntax = row.get("_memory_syntax") if isinstance(row.get("_memory_syntax"), dict) else parse_memory_operand(str(row.get("ins") or ""))
            if syntax is not None:
                details["syntax_operand"] = syntax
                details["syntax_correlated"] = all(
                    (str(details.get(key)).upper() == str(syntax.get(source)).upper()
                     if key in {"segment", "seg"} else details.get(key) == syntax.get(source))
                    for key, source in (("segment", "segment"), ("offset", "disp"))
                    if details.get(key) is not None
                )
            if details:
                node.metadata = details
        return node_id

    def load_frame_slot(self, slot: int, size: int, width: int, idx: int, rip: int, tid: int, region: str | None, source: str = "macro") -> int:
        identity = MemoryIdentity("FRAME_LOCAL", self.frame_id, int(slot))
        return self._resolve_load(identity, max(1, size), width, idx, rip, tid, region, None, source)

    def store(self, row: dict, mem: dict, value_node: int, idx: int, rip: int, tid: int, region: str | None) -> int:
        size = max(1, int(mem.get("size") or 8))
        provisional = self.classify(row, mem)
        key = provisional.base_key()
        self.versions[key] += 1
        identity = MemoryIdentity(
            provisional.kind, provisional.frame, provisional.slot, self.versions[key], provisional.address,
            writer_idx=idx, writer_rip=rip,
        )
        def_node = self.ir.add(
            "MEMDEF", size * 8, args=(value_node,), proof=self.ir.nodes[value_node].proof if value_node in self.ir.nodes else "TRACE_CORROBORATED",
            memory_identity=identity, origin_rips=(rip,), origin_indices=((tid, idx),), text=row.get("ins", ""), region=region,
        )
        mdef = MemoryDef(def_node, value_node, identity, size, idx, rip, region)
        self.ir.memory_defs.append(mdef)
        for byte_key in self._byte_keys(identity, size):
            self.last_def_byte[byte_key] = mdef
        self.stats[f"stores_{identity.kind.lower()}"] += 1
        if identity.kind in {"EXTERNAL_OBJECT", "STATIC_IMAGE", "UNKNOWN_MEMORY"}:
            store_root = self.ir.add(
                "STORE_EXT", size * 8, args=(value_node,), memory_identity=identity,
                origin_rips=(rip,), origin_indices=((tid, idx),), text=row.get("ins", ""), region=region,
            )
            self.ir.roots.add(store_root)
        return def_node

    def def_for_frame_slot(self, slot: int) -> int | None:
        d = self.last_def_byte.get(("FRAME_LOCAL", self.frame_id, slot))
        return d.node_id if d else None

    def wrap_loop_memory(self, loop: RepeatRegion, changed_keys: set[tuple], tid: int) -> list[int]:
        wrapped: list[int] = []
        seen_defs: set[int] = set()
        for key in changed_keys:
            mdef = self.last_def_byte.get(key)
            if mdef is None or mdef.node_id in seen_defs:
                continue
            seen_defs.add(mdef.node_id)
            carry = self.ir.add(
                "LOOP_CARRY", self.ir.nodes[mdef.node_id].width, args=(mdef.node_id,),
                proof="TRACE_CORROBORATED", scope="OBSERVED_PATH",
                origin_rips=self.ir.nodes[mdef.node_id].origin_rips,
                origin_indices=((tid, loop.after_repeat_idx),), region=None,
                metadata={
                    "repeat_count": loop.repeat_count,
                    "template_def": mdef.node_id,
                    "loop_id": loop.region_id,
                    "memory_slot": mdef.identity.slot,
                },
                text=f"memory after {loop.region_id}",
            )
            base_key = mdef.identity.base_key()
            self.versions[base_key] += 1
            identity = MemoryIdentity(
                mdef.identity.kind, mdef.identity.frame, mdef.identity.slot,
                self.versions[base_key], mdef.identity.address,
                writer_idx=loop.after_repeat_idx, writer_rip=mdef.rip,
            )
            synthetic = MemoryDef(carry, carry, identity, mdef.size, loop.after_repeat_idx, mdef.rip, None)
            for bkey in self._byte_keys(identity, mdef.size):
                if bkey in changed_keys:
                    self.last_def_byte[bkey] = synthetic
            wrapped.append(carry)
        return wrapped


# ---------------------------------------------------------------------------
# Lowering
# ---------------------------------------------------------------------------

def validation_state(row: dict, mnem: str) -> str:
    validation = row.get("validation")
    if isinstance(validation, dict):
        checks = [validation.get("registers_ok")]
        if row.get("stores"):
            checks.append(validation.get("stores_ok"))
        if mnem.startswith("j") or mnem in {"cmp", "test", "bt"}:
            checks.append(validation.get("flags_ok"))
        if any(value is False for value in checks):
            return "MISMATCH"
        known = [value for value in checks if value is not None]
        if known and all(value is True for value in known):
            return "VALIDATED"
    return "UNVALIDATED"


def _row_rip(row: dict) -> int:
    return parse_int(row.get("rip")) or 0


def _macro_by_start(specs: list[MacroSpec]) -> dict[int, list[MacroSpec]]:
    out: dict[int, list[MacroSpec]] = defaultdict(list)
    for spec in specs:
        out[spec.start_rip].append(spec)
    return out


def _find_macro_boundary(rows: list[dict], pos: int, spec: MacroSpec, max_scan: int = 2048) -> int | None:
    if spec.end_rip is None or spec.end_rip == spec.start_rip:
        return pos + 1
    for j in range(pos + 1, min(len(rows), pos + max_scan)):
        if _row_rip(rows[j]) == spec.end_rip:
            return j
    return None


def _select_macro(rows: list[dict], pos: int, candidates: list[MacroSpec]) -> tuple[MacroSpec, int] | None:
    matches: list[tuple[int, int, MacroSpec]] = []
    for spec in candidates:
        if not spec.collapsible:
            continue
        end = _find_macro_boundary(rows, pos, spec)
        if end is None:
            continue
        matches.append((end - pos, PROOF_RANK.get(spec.proof, 0), spec))
    if not matches:
        return None
    length, _rank, spec = max(matches, key=lambda x: (x[0], x[1]))
    return spec, pos + length


def _fact_input(ir: SemanticIR, facts: FactDB, rip: int, name: str, width: int, tid: int, idx: int) -> int:
    fact = facts.best_reg_const(rip, name)
    if fact is not None:
        proof = str(fact.get("proof", "UNKNOWN"))
        value = fact.get("value")
        if isinstance(value, int) and proof_allows_const_fold(proof, ir.allow_trace_fold):
            return ir.const(width, value, proof=proof, origin_rips=(rip,), origin_indices=((tid, idx),), text=f"fact:{canonical_reg(name)}")
        if isinstance(value, int):
            return ir.input(width, canonical_reg(name), proof=proof, observed_value=value, origin_rips=(rip,), origin_indices=((tid, idx),))
    return ir.input(width, canonical_reg(name), proof="TRACE_ONLY", origin_rips=(rip,), origin_indices=((tid, idx),))


def _span_output_exact_writes(spec: MacroSpec, span_rows: list[dict]) -> dict[str, str]:
    wanted = {canonical_reg(r) for r in spec.output_regs if r}
    out: dict[str, str] = {}
    for row in span_rows:
        names = list(row.get("written_regs") or [])
        if not names:
            names = list((row.get("changed_regs") or {}).keys())
        for exact in names:
            c = canonical_reg(exact)
            if c in wanted and c not in {"rflags", "eflags"}:
                out[c] = exact
    return out


def _macro_default_width(spec: MacroSpec, exact_writes: dict[str, str]) -> int:
    widths = [reg_width(exact_writes[r]) for r in spec.output_regs if r in exact_writes]
    if widths:
        return max(widths)
    if spec.group in {"affine_mba_add32", "modular_constant_materializer32", "bool_scale_mask"}:
        return 32
    if spec.group in {"bit_test_to_bool", "contradictory_sign_zero"}:
        return 8
    return 64


def _span_writes_flags(span_rows: list[dict]) -> bool:
    for row in span_rows:
        names = set(row.get("written_regs") or []) | set((row.get("changed_regs") or {}).keys())
        if any(str(x).lower() in {"rflags", "eflags", "flags"} for x in names):
            return True
        if str(row.get("mnem") or "").lower() in FLAG_WRITER_MNEMS:
            return True
    return False


def _find_stack_load_in_span(span_rows: list[dict], offset: int) -> tuple[dict, dict] | None:
    for row in span_rows:
        rsp = parse_int((row.get("pre_regs") or {}).get("rsp"))
        if rsp is None:
            continue
        for load in row.get("loads") or []:
            ea = parse_int(load.get("ea"))
            if ea is None:
                continue
            if signed64((ea - rsp) & MASK64) == int(offset):
                return row, load
    return None


def _macro_node(
    ir: SemanticIR,
    spec: MacroSpec,
    last_by_reg: dict[str, int],
    idx: int,
    rip: int,
    tid: int,
    region: str | None,
    memssa: MemorySSA,
    span_rows: list[dict],
) -> tuple[dict[str, int], int | None]:
    args = tuple(
        last_by_reg.get(reg)
        or ir.input(64, reg, proof="TRACE_ONLY", origin_rips=(rip,), origin_indices=((tid, idx),))
        for reg in spec.input_regs
    )
    outputs: dict[str, int] = {}
    d = spec.details
    exact_writes = _span_output_exact_writes(spec, span_rows)
    macro_width = _macro_default_width(spec, exact_writes)

    # MODCONST_RSP is most useful when it rejoins MemorySSA rather than becoming
    # an opaque macro call.  The detector already provides final_offset/use_kind.
    if spec.group == "modconst_rsp_derivation" and isinstance(d.get("final_offset"), int):
        off = int(d["final_offset"])
        use_kind = str(d.get("use_kind") or "")
        if use_kind == "STACK_LOAD":
            found = _find_stack_load_in_span(span_rows, off)
            if found is not None:
                load_row, load = found
                size = max(1, int(load.get("size") or 8))
                node = memssa.load(
                    load_row, load, size * 8, int(load_row.get("idx", idx)), _row_rip(load_row), tid, region,
                    source=f"macro:{spec.kind}",
                )
            else:
                node = memssa.load_frame_slot(off, 8, 64, idx, rip, tid, region, source=f"macro:{spec.kind}")
            for reg in spec.output_regs:
                outputs[reg] = node
        elif use_kind == "RSP_VALUE":
            node = ir.add(
                "ADDR_FRAME", 64, args=(), proof=spec.proof, scope="OBSERVED_PATH",
                memory_identity=MemoryIdentity("FRAME_LOCAL", memssa.frame_id, off),
                origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression, region=region,
                metadata={"macro": spec.key, "pointer_semantics_proven": bool(d.get("pointer_semantics_proven"))},
            )
            for reg in spec.output_regs:
                outputs[reg] = node
        else:
            node = ir.add(
                f"MACRO_{spec.kind}", macro_width, args=args, proof=spec.proof,
                origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression,
                region=region, metadata={"macro": spec.key, "group": spec.group, "details": d},
            )
            for reg in spec.output_regs:
                outputs[reg] = node
        flags = None
        if _span_writes_flags(span_rows):
            flags = ir.add(
                "UNKNOWN_FLAGS", 1, proof="TRACE_ONLY", origin_rips=(rip,), origin_indices=((tid, idx),),
                text=f"flags after {spec.kind}", region=region, metadata={"macro": spec.key},
            )
        return outputs, flags

    # Trace-verified modular materializers carry a useful observed decoded value,
    # but remain a macro node unless proof is all-path/static.
    decoded = d.get("decoded_value")
    if spec.group in {"modular_constant_materializer32", "modular_constant_materializer64"} and isinstance(decoded, int) and proof_allows_const_fold(spec.proof, ir.allow_trace_fold):
        node = ir.const(32 if spec.group.endswith("32") else 64, decoded, proof=spec.proof, origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression)
    elif spec.group == "contradictory_sign_zero":
        node = ir.const(8, 0, proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression)
    elif spec.group == "boolean_xor" and len(args) >= 2:
        # Preserve full-register semantics around low-byte MBA operations.
        x_full, y_full = args[:2]
        x8 = ir.add("TRUNC8", 8, args=(x_full,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        y8 = ir.add("TRUNC8", 8, args=(y_full,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        low_xor = ir.add("MACRO_BOOLEAN_XOR", 8, args=(x8, y8), proof=spec.proof, origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression, region=region, metadata={"macro": spec.key, "variant": d.get("variant")})
        dst = canonical_reg(d.get("dst_parent", ""))
        src = canonical_reg(d.get("src_parent", ""))
        tmp = canonical_reg(d.get("tmp_parent", ""))
        copy_mode = bool(d.get("copy_src_parent"))
        dst_base = x_full
        if copy_mode:
            x32 = ir.add("TRUNC32", 32, args=(x_full,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            dst_base = ir.add("ZEXT32", 64, args=(x32,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        if dst:
            outputs[dst] = ir.add("WRITE_LOW8", 64, args=(dst_base, low_xor), proof=spec.proof, origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        if d.get("variant") in {"demorgan-byte", "copy-demorgan-byte"}:
            low_or = ir.make("OR", 8, (x8, y8), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            low_not = ir.make("NOT", 8, (x8,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            if src:
                outputs[src] = ir.add("WRITE_LOW8", 64, args=(y_full, low_or), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            if tmp:
                x32 = ir.add("TRUNC32", 32, args=(x_full,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
                tmp_base = ir.add("ZEXT32", 64, args=(x32,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
                outputs[tmp] = ir.add("WRITE_LOW8", 64, args=(tmp_base, low_not), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        # The value identity is proven/trace-corroborated, but the detector does
        # not currently certify the exact final architectural FLAGS for every
        # BOOLEAN_XOR variant.  Keep the branch state conservative.
        flags = ir.add("UNKNOWN_FLAGS", 1, proof="TRACE_ONLY", origin_rips=(rip,), origin_indices=((tid, idx),), text=f"flags after {spec.kind}", region=region, metadata={"macro": spec.key}) if _span_writes_flags(span_rows) else None
        return outputs, flags
    elif spec.group == "demorgan_xnor64" and len(args) >= 2:
        a, b = args[:2]
        node = ir.add("MACRO_XNOR64", 64, args=(a, b), proof=spec.proof, origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression, region=region, metadata={"macro": spec.key})
        out = canonical_reg(d.get("out_parent", ""))
        scratch = [canonical_reg(x) for x in (d.get("scratch_parents") or [])]
        if out:
            outputs[out] = node
        if len(scratch) == 3:
            na, nb, t = scratch
            outputs[na] = ir.make("NOT", 64, (a,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            outputs[nb] = ir.make("NOT", 64, (b,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
            outputs[t] = ir.make("OR", 64, (a, outputs[nb]), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        flags = ir.add("MACRO_FLAGS", 1, args=(node,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), text="exact logical flags from final XNOR AND", region=region)
        return outputs, flags
    elif spec.group == "bitselect64" and len(args) >= 3:
        node = ir.add("MACRO_BITSELECT64", 64, args=args[:3], proof=spec.proof, origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression, region=region, metadata={"macro": spec.key})
        out = canonical_reg(d.get("out_parent", ""))
        mask_reg = canonical_reg(d.get("mask_parent", ""))
        if out:
            outputs[out] = node
        if mask_reg:
            outputs[mask_reg] = ir.make("OR", 64, (args[0], args[2]), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
    else:
        domain = None
        if isinstance(d.get("outputs"), list) and len(d["outputs"]) <= 32:
            domain = tuple(int(x) for x in d["outputs"])
        node = ir.add(
            f"MACRO_{spec.kind}", macro_width, args=args, proof=spec.proof,
            origin_rips=(rip,), origin_indices=((tid, idx),), text=spec.expression,
            domain=domain, region=region, metadata={"macro": spec.key, "group": spec.group, "details": d},
            observed_value=decoded if isinstance(decoded, int) else None,
        )

    for reg in spec.output_regs:
        outputs.setdefault(reg, node)

    # Composed rotate explicitly materializes a complement into a stack slot.
    if spec.group == "rotate_materialize_complement64" and isinstance(d.get("complement_slot"), int):
        comp = ir.make("NOT", 64, (node,), proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        slot = int(d["complement_slot"])
        key = ("FRAME_LOCAL", memssa.frame_id, slot)
        memssa.versions[key] += 1
        identity = MemoryIdentity("FRAME_LOCAL", memssa.frame_id, slot, memssa.versions[key], None, idx, rip)
        def_node = ir.add("MEMDEF", 64, args=(comp,), proof="ALGEBRAIC_PROVEN", memory_identity=identity, origin_rips=(rip,), origin_indices=((tid, idx),), region=region, text=spec.expression)
        mdef = MemoryDef(def_node, comp, identity, 8, idx, rip, region)
        ir.memory_defs.append(mdef)
        for j in range(8):
            memssa.last_def_byte[("FRAME_LOCAL", memssa.frame_id, slot + j)] = mdef

    # Generic macros do NOT get fabricated flags.  Preserve flags only when the
    # span provably does not write them; otherwise expose an explicit unknown.
    flags = None
    if _span_writes_flags(span_rows):
        flags = ir.add(
            "UNKNOWN_FLAGS", 1, proof="TRACE_ONLY", origin_rips=(rip,), origin_indices=((tid, idx),),
            text=f"flags after {spec.kind}", region=region, metadata={"macro": spec.key},
        )
    return outputs, flags



def _split_operands(ins: str) -> list[str]:
    """Split Intel operands without breaking commas inside []/()/{}."""
    text = str(ins or "").strip()
    if not text:
        return []
    parts = text.split(None, 1)
    if len(parts) < 2:
        return []
    body = parts[1]
    out, cur = [], []
    depth = 0
    pairs = {"[": "]", "(": ")", "{": "}"}
    opens, closes = set(pairs), set(pairs.values())
    for ch in body:
        if ch in opens:
            depth += 1
        elif ch in closes and depth:
            depth -= 1
        if ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                out.append(tok)
            cur = []
        else:
            cur.append(ch)
    tok = "".join(cur).strip()
    if tok:
        out.append(tok)
    return out


def _clean_operand_token(token: str) -> str:
    t = str(token or "").strip().lower()
    # Strip common size/segment decoration but retain the actual operand.
    t = re.sub(r"\b(?:byte|word|dword|qword|xmmword|ymmword|zmmword)\s+ptr\s+", "", t)
    t = re.sub(r"\b(?:ds|ss|cs|es|fs|gs):", "", t)
    return t.strip()


def _operand_is_register(token: str) -> bool:
    t = _clean_operand_token(token)
    return canonical_reg(t) in {
        "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
        "r8","r9","r10","r11","r12","r13","r14","r15",
    } and "[" not in t


def _fallback_value_operand(
    token: str,
    row: dict,
    rip: int,
    idx: int,
    width: int,
    read_reg_node,
    memssa: MemorySSA,
    frame_tid: int,
    region: str | None,
) -> int | None:
    t = _clean_operand_token(token)
    if _operand_is_register(t):
        return read_reg_node(t, rip, idx)
    val = parse_int(t)
    if val is not None:
        return None if width <= 0 else memssa.ir.const(width, val, proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((frame_tid, idx),))
    # A real memory value must be corroborated by semantic_events.loads.  This
    # fallback never invents an address-based read from syntax alone.
    loads = row.get("loads") or []
    if "[" in t and loads:
        load = loads[-1]
        size = max(1, int(load.get("size") or max(1, width // 8)))
        return memssa.load(row, load, size * 8, idx, rip, frame_tid, region)
    return None


def _stack_alloc_amount(ins: str) -> int | None:
    """Return a positive RSP allocation amount for `sub rsp,N` / `lea rsp,[rsp-N]`."""
    text = str(ins or "").strip().lower()
    m = re.match(r"sub\s+rsp\s*,\s*(0x[0-9a-f]+|[0-9a-f]+)\b", text, re.I)
    if m:
        return parse_asm_int(m.group(1))
    m = re.match(r"lea\s+rsp\s*,\s*(?:qword\s+ptr\s+)?(?:ss:)?\[\s*rsp\s*-\s*(0x[0-9a-f]+|[0-9a-f]+)\s*\]", text, re.I)
    if m:
        return parse_asm_int(m.group(1))
    return None


def _stack_dealloc_amount(ins: str) -> int | None:
    """Return a positive RSP deallocation amount for `add rsp,N` / `lea rsp,[rsp+N]`."""
    text = str(ins or "").strip().lower()
    m = re.match(r"add\s+rsp\s*,\s*(0x[0-9a-f]+|[0-9a-f]+)\b", text, re.I)
    if m:
        return parse_asm_int(m.group(1))
    m = re.match(r"lea\s+rsp\s*,\s*(?:qword\s+ptr\s+)?(?:ss:)?\[\s*rsp\s*\+\s*(0x[0-9a-f]+|[0-9a-f]+)\s*\]", text, re.I)
    if m:
        return parse_asm_int(m.group(1))
    return None


def _restore_sequence_after_dealloc(rows: list[dict], pos: int, saved: list[str]) -> dict[str, Any]:
    """Validate reverse restores after an already-located stack deallocation."""
    j = pos + 1
    expected = list(reversed(saved))
    matched: list[str] = []
    for want in expected:
        if j >= len(rows):
            break
        mn = str(rows[j].get("mnem") or "").lower()
        ins = str(rows[j].get("ins") or "")
        if want == "rflags":
            if mn != "popfq":
                break
            matched.append("rflags")
            j += 1
            continue
        if mn != "pop":
            break
        ops = _split_operands(ins)
        if not ops or canonical_reg(ops[0]) != canonical_reg(want):
            break
        matched.append(want)
        j += 1
    exact = len(matched) == len(expected)
    return {
        "dealloc_pos": pos,
        "dealloc_idx": int(rows[pos].get("idx", pos)),
        "dealloc_rip": parse_int(rows[pos].get("rip")),
        "epilogue_end_pos": (j - 1) if exact else pos,
        "matched_restores": matched,
        "close_confidence": "EPILOGUE_MATCHED_EXACT" if exact else "DEALLOC_MATCHED",
    }


def _index_stack_deallocations(rows: list[dict]) -> dict[int, list[int]]:
    """One linear pass: allocation-size -> sorted deallocation row positions."""
    out: dict[int, list[int]] = defaultdict(list)
    for pos, row in enumerate(rows):
        amount = _stack_dealloc_amount(str(row.get("ins") or ""))
        if amount is not None:
            out[int(amount)].append(pos)
    return out


def _match_stack_frame_epilogue_indexed(
    rows: list[dict], reg: dict[str, Any], search_end: int,
    dealloc_by_size: dict[int, list[int]],
) -> dict[str, Any] | None:
    """O(log N) lookup for the first exact-size close inside this owner's scope."""
    positions = dealloc_by_size.get(int(reg["local_size"])) or []
    if not positions:
        return None
    body = int(reg["body_pos"])
    at = bisect.bisect_left(positions, body)
    if at >= len(positions):
        return None
    pos = positions[at]
    if pos > search_end:
        return None
    return _restore_sequence_after_dealloc(rows, pos, list(reg.get("saved") or []))

def _rsp_index_disp(ins: str) -> tuple[str | None, int] | None:
    """Parse [rsp + index*1 + disp] / [rsp + disp] addressing used by frame-parent accesses.

    This helper is intentionally narrow.  It recognizes only scale=1 forms so a
    successful match is an exact byte-offset identity, not a heuristic table decode.
    """
    text = _clean_operand_token(ins)
    m = re.search(r"\[([^\]]+)\]", text, re.I)
    if not m:
        return None
    body = m.group(1).replace(" ", "").lower()
    if "rsp" not in body:
        return None
    # Normalize subtraction into signed terms.
    parts = re.findall(r"[+-]?[^+-]+", body)
    index_reg = None
    disp = 0
    saw_rsp = False
    for raw in parts:
        sign = -1 if raw.startswith("-") else 1
        term = raw[1:] if raw[:1] in "+-" else raw
        if term == "rsp":
            if sign != 1:
                return None
            saw_rsp = True
            continue
        rm = re.fullmatch(r"(r(?:ax|bx|cx|dx|sp|bp|si|di|8|9|10|11|12|13|14|15))(?:\*1)?", term, re.I)
        if rm:
            reg = canonical_reg(rm.group(1))
            if reg == "rsp" or sign != 1 or index_reg is not None:
                return None
            index_reg = reg
            continue
        value = parse_asm_int(term)
        if value is None:
            return None
        disp += sign * int(value)
    return (index_reg, disp) if saw_rsp else None


def detect_stack_frame_regions(rows: list[dict]) -> list[dict[str, Any]]:
    """Detect conservative observed stack owners in O(rows + owners log closes).

    CALLEE_FRAME is deliberately strict: exactly the eight observed nonvolatile
    saves used by the recovered layouts, in any order, followed by one exact RSP
    allocation.  This avoids interpreting arbitrary obfuscation PUSH sequences as
    frame owners and was also the main V9 performance hardening.

    STATE_FRAME accepts the exact PUSHFQ + allocation form.  The proven identity
    remains geometric only: body_rsp + boundary_delta == pre_prologue_rsp.
    """
    regions: list[dict[str, Any]] = []
    i = 0
    nonvolatile8 = {"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"}
    while i < len(rows):
        row = rows[i]
        mnem = str(row.get("mnem") or "").lower()
        if mnem not in {"push", "pushfq"}:
            i += 1
            continue
        start = i
        saved: list[str] = []
        has_pushfq = False
        j = i
        while j < len(rows):
            r = rows[j]
            mn = str(r.get("mnem") or "").lower()
            if mn == "pushfq":
                if saved:  # only exact PUSHFQ-first state frames are accepted
                    break
                has_pushfq = True
                saved.append("rflags")
                j += 1
                break
            if mn == "push":
                ops = _split_operands(str(r.get("ins") or ""))
                if not ops or not _operand_is_register(ops[0]):
                    break
                saved.append(canonical_reg(ops[0]))
                j += 1
                if len(saved) > 8:
                    break
                continue
            break
        if j >= len(rows):
            break
        alloc = _stack_alloc_amount(str(rows[j].get("ins") or ""))
        callee_ok = (not has_pushfq and len(saved) == 8 and len(set(saved)) == 8 and set(saved) == nonvolatile8)
        state_ok = (has_pushfq and saved == ["rflags"])
        if alloc is None or not (callee_ok or state_ok):
            i += 1
            continue
        saved_bytes = 8 * len(saved)
        boundary_delta = saved_bytes + int(alloc)
        regions.append({
            "kind": "STATE_FRAME" if has_pushfq else "CALLEE_FRAME",
            "start_pos": start,
            "alloc_pos": j,
            "body_pos": j + 1,
            "start_idx": int(rows[start].get("idx", start)),
            "start_rip": parse_int(rows[start].get("rip")),
            "alloc_idx": int(rows[j].get("idx", j)),
            "alloc_rip": parse_int(rows[j].get("rip")),
            "saved": saved,
            "saved_bytes": saved_bytes,
            "local_size": int(alloc),
            "boundary_delta": boundary_delta,
            "parent_delta": boundary_delta,  # compatibility only; not semantic parent proof
            "has_pushfq": has_pushfq,
            "boundary_identity": "PRE_PROLOGUE_RSP",
        })
        i = j + 1

    # One global close index replaces per-owner scans over large row ranges.
    dealloc_by_size = _index_stack_deallocations(rows)
    for k, reg in enumerate(regions):
        next_start = regions[k + 1]["start_pos"] - 1 if k + 1 < len(regions) else len(rows) - 1
        epi = _match_stack_frame_epilogue_indexed(rows, reg, next_start, dealloc_by_size)
        if epi is not None:
            reg.update(epi)
            reg["end_pos"] = int(epi["epilogue_end_pos"])
            reg["scope_source"] = "MATCHED_EPILOGUE"
        else:
            reg["end_pos"] = next_start
            reg["close_confidence"] = "FALLBACK_NEXT_OWNER"
            reg["scope_source"] = "NEXT_OWNER_FALLBACK"
        if reg["end_pos"] >= 0 and rows:
            reg["end_idx"] = int(rows[reg["end_pos"]].get("idx", reg["end_pos"]))
            reg["end_rip"] = parse_int(rows[reg["end_pos"]].get("rip"))
    return regions

def annotate_stack_frame_regions_with_repeats(
    regions: list[dict[str, Any]], loops: list[RepeatRegion]
) -> list[dict[str, Any]]:
    """Attach repeat-phase metadata and derive signature-level occurrence counts."""
    for reg in regions:
        reg["repeat_region"] = None
        reg["observed_occurrences"] = 1
        start_idx = int(reg.get("start_idx", -1))
        for loop in loops:
            if loop.representative_start_idx <= start_idx <= loop.representative_end_idx:
                reg["repeat_region"] = loop.region_id
                reg["observed_occurrences"] = loop.repeat_count
                break

    # Stable signature ids are structural, not address-based.  Reserve A/B/...
    # for signatures that actually participate in a detected repeated region;
    # unrelated state/reference frames must not shift the repeated phase labels.
    def sig_key(reg: dict[str, Any]) -> tuple:
        return (
            reg.get("kind"), tuple(reg.get("saved") or ()), int(reg.get("local_size", 0)),
            int(reg.get("boundary_delta", 0)),
        )

    sig_order: dict[tuple, str] = {}
    next_letter = 0
    for reg in regions:
        if not reg.get("repeat_region"):
            continue
        key = sig_key(reg)
        if key not in sig_order:
            label = chr(ord("A") + next_letter) if next_letter < 26 else str(next_letter + 1)
            sig_order[key] = f"STACK_PHASE_{label}"
            next_letter += 1
    next_layout = 1
    for reg in regions:
        key = sig_key(reg)
        if key not in sig_order:
            sig_order[key] = f"STACK_LAYOUT_{next_layout}"
            next_layout += 1
        reg["signature_id"] = sig_order[key]
    return regions


def summarize_stack_frame_signatures(regions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for reg in regions:
        sid = str(reg.get("signature_id") or "STACK_PHASE_UNKNOWN")
        rec = grouped.setdefault(sid, {
            "signature_id": sid,
            "kind": reg.get("kind"),
            "saved": list(reg.get("saved") or []),
            "saved_bytes": int(reg.get("saved_bytes", 0)),
            "local_size": int(reg.get("local_size", 0)),
            "boundary_delta": int(reg.get("boundary_delta", 0)),
            "boundary_identity": reg.get("boundary_identity"),
            "lowered_occurrences": 0,
            "observed_occurrences": 0,
            "repeat_regions": [],
            "owners": [],
        })
        rec["lowered_occurrences"] += 1
        rec["observed_occurrences"] += int(reg.get("observed_occurrences", 1))
        rr = reg.get("repeat_region")
        if rr and rr not in rec["repeat_regions"]:
            rec["repeat_regions"].append(rr)
        rec["owners"].append({
            "start_idx": reg.get("start_idx"),
            "start_rip": reg.get("start_rip"),
            "scope_source": reg.get("scope_source"),
            "close_confidence": reg.get("close_confidence"),
        })
    return list(grouped.values())


def annotate_stack_frame_accesses(rows: list[dict], regions: list[dict[str, Any]]) -> None:
    """Annotate exact boundary accesses with a single row sweep.

    No row×region nested walk and no owner object is attached to every row.
    Only actual boundary hits receive compact metadata.  Semantic parent
    promotion remains separate/proof-gated.
    """
    if not rows or not regions:
        return
    regs = sorted(regions, key=lambda r: int(r["body_pos"]))
    ri = 0
    active: dict[str, Any] | None = None
    for pos, row in enumerate(rows):
        while active is not None and pos > int(active["end_pos"]):
            active = None
        while ri < len(regs) and int(regs[ri]["body_pos"]) <= pos:
            candidate = regs[ri]
            ri += 1
            if pos <= int(candidate["end_pos"]):
                active = candidate
        if active is None or pos < int(active["body_pos"]) or pos > int(active["end_pos"]):
            continue
        parsed = _rsp_index_disp(str(row.get("ins") or ""))
        if parsed is None:
            continue
        index_reg, disp = parsed
        if disp == int(active["boundary_delta"]):
            row["_v9_frame_boundary_access"] = {
                "index_reg": index_reg,
                "delta": disp,
                "owner_rip": active.get("start_rip"),
                "owner_idx": active.get("start_idx"),
                "signature_id": active.get("signature_id"),
                "kind": "FRAME_BOUNDARY",
                "boundary_identity": "PRE_PROLOGUE_RSP",
                "semantic_parent_proven": False,
            }
        elif active.get("has_pushfq") and index_reg is None and disp == int(active["boundary_delta"]) - 8:
            row["_v9_frame_boundary_access"] = {
                "index_reg": None,
                "delta": disp,
                "owner_rip": active.get("start_rip"),
                "owner_idx": active.get("start_idx"),
                "signature_id": active.get("signature_id"),
                "kind": "SAVED_ENTRY_RFLAGS",
                "boundary_identity": "SAVED_ENTRY_RFLAGS",
                "semantic_parent_proven": False,
            }

def _next_rip_for_row(row: dict[str, Any], rip: int, ins: str) -> tuple[int | None, str]:
    """Return the next RIP plus the strongest available evidence class.

    Instruction-size/raw-byte evidence is architectural.  A producer-provided
    ``next_rip`` is retained only as trace corroboration; it is never promoted
    to a symbolic PC input.
    """
    size = parse_int(row.get("instruction_size") or row.get("size"))
    if size is not None and size > 0:
        return rip + size, "INSTRUCTION_SIZE"
    raw = row.get("raw") or row.get("bytes")
    if isinstance(raw, str):
        encoded = re.sub(r"[^0-9a-fA-F]", "", raw)
        if encoded and len(encoded) % 2 == 0:
            return rip + len(encoded) // 2, "RAW_BYTES"
    for key in ("next_rip", "fallthrough_rip", "next_ip"):
        value = parse_int(row.get(key))
        if value is not None:
            return value, "TRACE_CORROBORATED_NEXT_RIP"
    return None, "UNAVAILABLE"


def _lea_address_node_v12(row: dict[str, Any], ir: SemanticIR, rip: int, idx: int, tid: int,
                          region: str | None, read_reg_node) -> int:
    """Lower LEA as address arithmetic without a fake global PC dependency."""
    ops = _split_operands(str(row.get("ins") or ""))
    parsed = parse_memory_operand(ops[1] if len(ops) >= 2 else "")
    common = {"origin_rips": (rip,), "origin_indices": ((tid, idx),), "region": region}
    if parsed is None:
        return ir.add(
            "UNRESOLVED_ADDRESS", 64, proof="UNKNOWN", text=row.get("ins", ""),
            metadata={"reason": "unparseable_lea"}, **common,
        )
    if parsed.get("base") == "rip":
        next_rip, evidence = _next_rip_for_row(row, rip, str(row.get("ins") or ""))
        if next_rip is None:
            return ir.add(
                "UNRESOLVED_ADDRESS", 64, proof="UNKNOWN", text=row.get("ins", ""),
                metadata={"syntax": parsed, "reason": "missing_architectural_next_rip"}, **common,
            )
        pc_proof = "STATIC_PROVEN" if evidence in {"INSTRUCTION_SIZE", "RAW_BYTES"} else "TRACE_CORROBORATED"
        pc = ir.const(64, int(next_rip), proof=pc_proof, **common)
        disp_value = int(parsed["disp"])
        disp = ir.const(64, disp_value & MASK64, proof="STATIC_PROVEN", **common)
        metadata = {
            "canonical": "RIP_RELATIVE_LEA",
            "syntax": parsed,
            "instruction_rip": rip,
            "next_rip": int(next_rip),
            "signed_disp": disp_value,
            "next_rip_evidence": evidence,
            "effective_inputs": [],
            "proof_basis": "X86_RIP_RELATIVE_LEA",
        }
        # When instruction length/bytes prove next_rip, the whole LEA is a
        # static constant.  Otherwise keep ADDR_PC with constant arguments and
        # TRACE_CORROBORATED proof; either way there is no PC_BASE leaf.
        if pc_proof == "STATIC_PROVEN":
            result = (int(next_rip) + disp_value) & MASK64
            out = ir.const(64, result, proof="STATIC_PROVEN", **common)
            ir.nodes[out].metadata.update(metadata)
            ir.nodes[out].value_kind = "ADDRESS"
            return out
        return ir.add(
            "ADDR_PC", 64, args=(pc, disp), proof="TRACE_CORROBORATED",
            value_kind="ADDRESS", metadata=metadata, **common,
        )

    terms: list[int] = []
    if parsed.get("base"):
        terms.append(read_reg_node(parsed["base"], rip, idx))
    if parsed.get("index"):
        index = read_reg_node(parsed["index"], rip, idx)
        if parsed["scale"] != 1:
            index = ir.make("MUL", 64, (index, ir.const(64, parsed["scale"])), **common)
        terms.append(index)
    if parsed.get("disp"):
        terms.append(ir.const(64, int(parsed["disp"]) & MASK64, proof="STATIC_PROVEN", **common))
    if not terms:
        return ir.add(
            "UNRESOLVED_ADDRESS", 64, proof="UNKNOWN", text=row.get("ins", ""),
            metadata={"syntax": parsed, "reason": "unmodelable_lea"}, **common,
        )
    result = terms[0]
    for term in terms[1:]:
        result = ir.make("ADD", 64, (result, term), **common)
    return result

def _lea_address_node(ins: str, ir: SemanticIR, rip: int, idx: int, tid: int, region: str | None, read_reg_node) -> int | None:
    """Build exact LEA address arithmetic for absolute/reg+disp/scale forms.

    Memory is never dereferenced here.  This exists chiefly so encoded direct
    transfers such as `lea rax,[CONST]; lea rax,[rax-CONST]; jmp rax` fold to a
    constant target algebraically.
    """
    ops = _split_operands(ins)
    if len(ops) < 2:
        return None
    src = _clean_operand_token(ops[1])
    m = re.fullmatch(r"\[([^\]]+)\]", src)
    if not m:
        return None
    body = m.group(1).replace(" ", "").lower()
    # RIP-relative LEA requires instruction length to be exact; skip it here.
    if "rip" in body:
        return None
    terms = re.findall(r"[+-]?[^+-]+", body)
    acc: int | None = None
    for raw in terms:
        sign = -1 if raw.startswith("-") else 1
        term = raw[1:] if raw[:1] in "+-" else raw
        node: int | None = None
        rm = re.fullmatch(r"(r(?:ax|bx|cx|dx|sp|bp|si|di|8|9|10|11|12|13|14|15))(?:\*(1|2|4|8))?", term, re.I)
        if rm:
            node = read_reg_node(rm.group(1), rip, idx)
            scale = int(rm.group(2) or 1)
            if scale != 1:
                node = ir.make("MUL", 64, (node, ir.const(64, scale)), origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        else:
            value = parse_asm_int(term)
            if value is None:
                return None
            node = ir.const(64, (sign * int(value)) & MASK64, proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((tid, idx),))
            sign = 1  # sign already encoded into two's-complement constant
        if sign < 0:
            node = ir.make("NEG", 64, (node,), origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
        acc = node if acc is None else ir.make("ADD", 64, (acc, node), origin_rips=(rip,), origin_indices=((tid, idx),), region=region)
    return acc

def _lea_rsp_offset(ins: str) -> int | None:
    m = re.search(r"\[\s*rsp\s*([+-])\s*(0x[0-9a-f]+|[0-9a-f]+)\s*\]", ins, re.I)
    if not m:
        if re.search(r"\[\s*rsp\s*\]", ins, re.I):
            return 0
        return None
    val = parse_asm_int(m.group(2))
    if val is None:
        return None
    return val if m.group(1) == "+" else -val


def lower_rows(
    rows: list[dict],
    frame: V7Frame,
    facts: FactDB,
    macro_specs: list[MacroSpec],
    loops: list[RepeatRegion],
    image_base: int | None = None,
    image_size: int | None = None,
    allow_trace_fold: bool = False,
    bounded_recovery: bool = False,
    recovery_level: str = "full",
    memory_use_sink=None,
    retain_memory_uses: bool = True,
) -> tuple[SemanticIR, Counter, MemorySSA]:
    ir = SemanticIR(allow_trace_fold=allow_trace_fold)
    ir.source_rows = rows
    diag = Counter()
    _frame_t0 = time.perf_counter()
    stack_regions = detect_stack_frame_regions(rows)
    annotate_stack_frame_regions_with_repeats(stack_regions, loops)
    annotate_stack_frame_accesses(rows, stack_regions)
    diag["frame_recovery_seconds"] = round(time.perf_counter() - _frame_t0, 6)
    ir.stack_frame_regions = stack_regions
    ir.stack_frame_signatures = summarize_stack_frame_signatures(stack_regions)
    diag["stack_frame_regions"] = len(stack_regions)
    diag["frame_boundary_accesses"] = sum(1 for r in rows if r.get("_v9_frame_boundary_access"))
    diag["parent_stack_accesses"] = sum(
        1 for r in rows
        if isinstance(r.get("_v9_frame_boundary_access"), dict)
        and r["_v9_frame_boundary_access"].get("semantic_parent_proven")
    )
    last_by_reg: dict[str, int] = {}
    last_flags: int | None = None
    saved_flags: list[int] = []
    memssa = MemorySSA(ir, frame.frame_id, image_base, image_size,
                       use_sink=memory_use_sink, retain_uses=retain_memory_uses)

    def read_reg_node(exact_name: str, rip: int, idx: int) -> int:
        c = canonical_reg(exact_name)
        w = reg_width(exact_name)
        full = last_by_reg.get(c)
        if full is None:
            full = _fact_input(ir, facts, rip, c, 64, frame.tid, idx)
        if w == 64:
            return full
        return ir.add(f"TRUNC{w}", w, args=(full,), proof=ir.nodes[full].proof if full in ir.nodes else "TRACE_ONLY", origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=active_loop.region_id if active_loop else None)

    def write_reg_node(exact_name: str, value_node: int, rip: int, idx: int, region: str | None) -> int:
        c = canonical_reg(exact_name)
        w = reg_width(exact_name)
        vnode = ir.nodes.get(value_node)
        vproof = vnode.proof if vnode else "TRACE_CORROBORATED"
        vwidth = vnode.width if vnode else 64
        if w == 64:
            full = value_node
        elif w == 32:
            low = value_node if vwidth == 32 else ir.add("TRUNC32", 32, args=(value_node,), proof=vproof, origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region)
            full = ir.add("ZEXT32", 64, args=(low,), proof=vproof, origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region)
        else:
            low = value_node if vwidth == w else ir.add(f"TRUNC{w}", w, args=(value_node,), proof=vproof, origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region)
            old = last_by_reg.get(c) or _fact_input(ir, facts, rip, c, 64, frame.tid, idx)
            full = ir.add(f"WRITE_LOW{w}", 64, args=(old, low), proof=proof_min(ir.nodes[old].proof if old in ir.nodes else "TRACE_ONLY", vproof), origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region)
        last_by_reg[c] = full
        return full

    def decorate_memory_load(row: dict, value_node: int, load_width: int, rip: int, idx: int, region: str | None) -> int:
        meta = row.get("_v9_frame_boundary_access")
        base_node = ir.nodes.get(value_node)
        proof = proof_min(base_node.proof if base_node else "TRACE_ONLY", "TRACE_CORROBORATED")
        if isinstance(meta, dict):
            kind = str(meta.get("kind") or "")
            if kind == "SAVED_ENTRY_RFLAGS":
                return ir.add(
                    "SAVED_ENTRY_RFLAGS", load_width, args=(value_node,), proof=proof,
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                    metadata=dict(meta), text="saved entry RFLAGS via frame-boundary identity",
                )
            if kind == "FRAME_BOUNDARY":
                index_reg = meta.get("index_reg")
                fargs = [value_node]
                if index_reg:
                    fargs.append(read_reg_node(str(index_reg), rip, idx))
                return ir.add(
                    "FRAME_BOUNDARY_LOAD", load_width, args=tuple(fargs), proof=proof,
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                    metadata=dict(meta),
                    text=(f"pre-prologue stack boundary indexed by {index_reg}" if index_reg else "pre-prologue stack boundary"),
                )
        candidates = list(row.get("inputs") or []) + list(row.get("loads") or [])
        structured = next((x for x in candidates if isinstance(x, dict) and
                           (x.get("segment") or x.get("seg") or x.get("offset") is not None
                            or x.get("base") or x.get("base_reg"))), None)
        if structured:
            base = structured.get("base") or structured.get("base_reg") or structured.get("object_base")
            offset = parse_int(structured.get("offset"))
            segment = str(structured.get("segment") or structured.get("seg") or "").upper()
            syntax = row.get("_memory_syntax") if isinstance(row.get("_memory_syntax"), dict) else parse_memory_operand(str(row.get("ins") or ""))
            syntax_base = syntax.get("base") if syntax else None
            syntax_offset = syntax.get("disp") if syntax else None
            syntax_ok = structured.get("syntax_correlated") is True or syntax is not None
            if segment == "GS" and offset == 0x18 and load_width == 64 and syntax_ok:
                return ir.add("GS_LOAD64", 64, args=(value_node,), proof=proof,
                              origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                              value_kind="INTEGER",
                              metadata={"segment": "GS", "offset": 0x18,
                                        "syntax_correlated": True,
                                        "structural_proof": "ASSEMBLY_OPERAND_STRUCTURAL"}, text="GS:[0x18]")
            if (base is not None and offset is not None and load_width in {32, 64}
                    and syntax_ok and syntax_base is not None and syntax_offset == offset
                    and str(base).lower() == str(syntax_base).lower()):
                base_lower = str(base).lower()
                underlying_identity = base_node.memory_identity if base_node is not None else None
                if base_lower == "rsp" or (underlying_identity is not None and underlying_identity.kind == "FRAME_LOCAL"):
                    # Stack slots already have exact MemorySSA/FRAME_LOCAL identity.
                    # A BASE_OFFSET_LOAD wrapper only duplicates that identity and
                    # destroys alpha-equivalence across otherwise identical stages.
                    diag["stack_base_offset_wrappers_suppressed"] += 1
                    if base_node is not None:
                        base_node.metadata.setdefault("stack_address_syntax", {
                            "base_reg": str(base), "offset": offset,
                            "proof": "ASSEMBLY_OPERAND_STRUCTURAL",
                        })
                    return value_node
                return ir.add(f"BASE_OFFSET_LOAD{load_width}", load_width, args=(value_node,), proof=proof,
                              origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                              metadata={"base_reg": str(base), "field_offset": offset,
                                        "syntax_correlated": True,
                                        "structural_proof": "BASE_PLUS_CONSTANT_OFFSET"},
                              text=f"base+0x{offset:X} load")
        return value_node

    macro_by_start = _macro_by_start(macro_specs)
    loops = sorted([x for x in loops if x.frame_id == frame.frame_id and x.tid == frame.tid], key=lambda x: x.representative_start_idx)
    loop_by_start = {x.representative_start_idx: x for x in loops}
    active_loop: RepeatRegion | None = None
    loop_entry_regs: dict[str, int] = {}
    loop_changed_regs: set[str] = set()
    loop_changed_mem_keys: set[tuple] = set()

    def close_loop(loop: RepeatRegion) -> None:
        nonlocal last_by_reg
        carries: list[int] = []
        for reg in sorted(loop_changed_regs):
            current = last_by_reg.get(reg)
            if current is None:
                continue
            entry = loop_entry_regs.get(reg)
            args = (current,) if entry is None else (entry, current)
            carry = ir.add(
                "LOOP_CARRY", ir.nodes[current].width if current in ir.nodes else 64,
                args=args, proof="TRACE_CORROBORATED", origin_indices=((frame.tid, loop.after_repeat_idx),),
                metadata={"repeat_count": loop.repeat_count, "loop_id": loop.region_id, "register": reg},
                text=f"{reg} after {loop.repeat_count} observed iterations",
            )
            last_by_reg[reg] = carry
            carries.append(carry)
        carries.extend(memssa.wrap_loop_memory(loop, loop_changed_mem_keys, frame.tid))
        loop_node = ir.add(
            "LOOP", 0, args=tuple(carries), proof="TRACE_CORROBORATED",
            origin_indices=((frame.tid, loop.representative_start_idx), (frame.tid, loop.after_repeat_idx)),
            metadata={
                "loop_id": loop.region_id,
                "repeat_count": loop.repeat_count,
                "representative_start_idx": loop.representative_start_idx,
                "representative_end_idx": loop.representative_end_idx,
                "after_repeat_idx": loop.after_repeat_idx,
                "structural_hash": loop.structural_hash,
            },
            text=f"REPEAT_OBSERVED({loop.repeat_count})",
        )
        ir.roots.add(loop_node)
        diag["loop_templates"] += 1
        diag["loop_iterations_observed"] += loop.repeat_count

    pos = 0
    while pos < len(rows):
        row = rows[pos]
        enriched = _enrich_row_memory_syntax(row)
        if enriched:
            diag["memory_syntax_records_enriched"] += enriched
            syntax_info = row.get("_memory_syntax")
            if isinstance(syntax_info, dict) and syntax_info.get("segment") == "GS":
                diag["gs_syntax_operands"] += 1
        idx = int(row["idx"])
        rip = _row_rip(row)
        ins = row.get("ins", "")
        mnem = row.get("mnem", "").lower()

        if active_loop is not None and idx > active_loop.representative_end_idx:
            close_loop(active_loop)
            active_loop = None
            loop_changed_regs.clear()
            loop_changed_mem_keys.clear()

        if idx in loop_by_start and active_loop is None:
            active_loop = loop_by_start[idx]
            loop_entry_regs = dict(last_by_reg)
            loop_changed_regs = set()
            loop_changed_mem_keys = set()

        region = active_loop.region_id if active_loop is not None else None
        validation = validation_state(row, mnem)

        # MacroIR is applied before instruction lowering.  Prefer the longest
        # representable macro beginning at this dynamic RIP.
        selected = _select_macro(rows, pos, macro_by_start.get(rip, []))
        if selected is not None:
            spec, end_pos = selected
            span_rows = rows[pos:end_pos]
            outputs, macro_flags = _macro_node(ir, spec, last_by_reg, idx, rip, frame.tid, region, memssa, span_rows)
            exact_writes = _span_output_exact_writes(spec, span_rows)
            for reg, node_id in outputs.items():
                vnode = ir.nodes.get(node_id)
                # BOOLEAN_XOR already returns a full-register merge node.
                if spec.group == "boolean_xor" and vnode is not None and vnode.width == 64:
                    last_by_reg[reg] = node_id
                else:
                    exact = exact_writes.get(reg)
                    if exact is None:
                        exact = exact_reg_for_width(reg, vnode.width if vnode is not None else 64)
                    write_reg_node(exact, node_id, rip, idx, region)
                if active_loop is not None:
                    loop_changed_regs.add(reg)
            if macro_flags is not None:
                last_flags = macro_flags
            raw = max(1, end_pos - pos)
            ir.macro_hits[spec.kind] += 1
            ir.macro_raw_rows_collapsed[spec.kind] += raw
            diag["macro_occurrences_lowered"] += 1
            diag["macro_raw_rows_collapsed"] += raw
            pos = end_pos
            continue

        width = 64
        written_exact = list(row.get("written_regs") or [])
        if written_exact:
            width = max(reg_width(x) for x in written_exact if x) if written_exact else 64
        args: list[int] = []
        seen_mem_ea: set[tuple[int | None, int]] = set()
        load_eas = {parse_int(load.get("ea")) for load in (row.get("loads") or [])}

        # Structured inputs are authoritative for registers/immediates.  A MEM
        # operand contributes a VALUE only when semantic_events confirms a load.
        # Destination-only memory (STORE/LEA address syntax) must never become a
        # fake COPY dependency.
        for inp in row.get("inputs") or []:
            kind = inp.get("kind")
            iw = int(inp.get("width") or width or 64)
            if kind == "reg":
                exact = inp.get("name", "")
                args.append(read_reg_node(exact, rip, idx))
            elif kind == "imm":
                value = parse_int(inp.get("value"))
                if value is not None:
                    args.append(ir.const(iw, value, proof="ALGEBRAIC_PROVEN", origin_rips=(rip,), origin_indices=((frame.tid, idx),)))
            elif kind in {"mem", "memory"}:
                ea = parse_int(inp.get("ea"))
                syntax_read = inp.get("syntax_correlated") is True and _memory_operand_is_read(ins, mnem)
                if ea not in load_eas and not syntax_read:
                    continue
                key = (ea, int(inp.get("size") or max(1, iw // 8)))
                if key not in seen_mem_ea:
                    loaded = memssa.load(row, inp, iw, idx, rip, frame.tid, region)
                    args.append(decorate_memory_load(row, loaded, iw, rip, idx, region))
                    seen_mem_ea.add(key)

        for load in row.get("loads") or []:
            ea = parse_int(load.get("ea"))
            size = int(load.get("size") or 8)
            key = (ea, size)
            if key not in seen_mem_ea:
                loaded = memssa.load(row, load, size * 8, idx, rip, frame.tid, region)
                args.append(decorate_memory_load(row, loaded, size * 8, rip, idx, region))
                seen_mem_ea.add(key)

        if not args:
            for name in row.get("read_regs") or []:
                args.append(read_reg_node(name, rip, idx))

        # V7 syntax fallback.  Structured semantic-event inputs remain the
        # authority; syntax is used only to fill an otherwise missing source.
        # This removes zero-arity add()/sub()/not() artifacts without turning
        # arbitrary textual memory operands into invented reads.
        asm_ops = _split_operands(ins)
        move_mnems = {"mov", "movabs", "movzx", "movsx", "movsxd"}
        binary_rmw = {"add", "sub", "and", "or", "xor", "shl", "sal", "shr", "sar", "rol", "ror", "adc", "sbb"}
        unary_rmw = {"not", "neg", "inc", "dec"}
        if mnem in move_mnems and args:
            # MOV has one value source; address bookkeeping/current destination
            # is not part of that value.
            args = [args[-1]]
        elif mnem in move_mnems and len(asm_ops) >= 2:
            src = _fallback_value_operand(asm_ops[-1], row, rip, idx, width, read_reg_node, memssa, frame.tid, region)
            if src is not None:
                args = [src]
        elif mnem in binary_rmw and len(args) < 2 and asm_ops:
            dst = read_reg_node(asm_ops[0], rip, idx) if _operand_is_register(asm_ops[0]) else None
            src = args[-1] if args else (_fallback_value_operand(asm_ops[-1], row, rip, idx, width, read_reg_node, memssa, frame.tid, region) if len(asm_ops) >= 2 else None)
            rebuilt = [x for x in (dst, src) if x is not None]
            if rebuilt:
                args = rebuilt
        elif mnem in unary_rmw and not args and asm_ops and _operand_is_register(asm_ops[0]):
            args = [read_reg_node(asm_ops[0], rip, idx)]
        elif mnem in {"cmp", "test"} and len(args) < 2 and asm_ops:
            # Preserve structured/event operands already recovered (notably a
            # GS memory input when semantic_events omitted loads) and fill only
            # the missing side from instruction syntax.
            rebuilt: list[int] = list(args)
            for tok in asm_ops[:2]:
                if len(rebuilt) >= 2:
                    break
                if "[" in tok and any(ir.nodes.get(x) and (ir.nodes[x].memory_identity or ir.nodes[x].op in {"GS_LOAD64", "BASE_OFFSET_LOAD32", "BASE_OFFSET_LOAD64"}) for x in rebuilt):
                    continue
                if _operand_is_register(tok):
                    node2 = read_reg_node(tok, rip, idx)
                else:
                    node2 = _fallback_value_operand(tok, row, rip, idx, width, read_reg_node, memssa, frame.tid, region)
                if node2 is not None and node2 not in rebuilt:
                    rebuilt.append(node2)
            if len(rebuilt) >= 2:
                args = rebuilt[:2]

        # Better semantics for calls/returns and flag consumers.
        op = ARITH.get(mnem)
        mul_high_node: int | None = None
        if mnem == "mul" and len(asm_ops) == 1:
            # One-operand MUL is implicit RAX -> RDX:RAX.  It is not the
            # ordinary modulo-width binary arithmetic operation.
            source = args[-1] if args else None
            if source is None:
                 source = _fallback_value_operand(asm_ops[0], row, rip, idx, width, read_reg_node, memssa, frame.tid, region)
            if source is None:
                 source = ir.add(
                     "UNKNOWN_INPUT", width, proof="UNKNOWN",
                     origin_rips=(rip,), origin_indices=((frame.tid, idx),),
                     region=region, text=f"unresolved operand of {ins}",
                     metadata={"reason": "MUL_OPERAND_UNOBSERVED", "operand": asm_ops[0]},
                 )
            implicit = read_reg_node("rax", rip, idx)
            if source is not None:
                pair = f"umul:{frame.tid}:{idx}"
                args = [implicit, source]
                op = "UMUL_LOW"
                mul_high_node = ir.add("UMUL_HIGH", width, args=args, proof="TRACE_CORROBORATED",
                                       origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                                       metadata={"pair_id": pair, "low_op": "UMUL_LOW", "high_op": "UMUL_HIGH",
                                                 "pair_role": "high", "flag_policy": "CF_OF_FROM_HIGH_ONLY", "other_flags": "UNKNOWN"},
                                       text=f"high half of {ins}")
        if mnem in {"cmp", "test"}:
            op = "FLAGS"
        elif mnem == "bt":
            op = "FLAGS_BITTEST"
        elif mnem.startswith("set"):
            op = "SETCC"
            args = ([last_flags] if last_flags is not None else []) + args
        elif mnem.startswith("cmov"):
            op = "CMOVCC"
            if last_flags is not None:
                args.append(last_flags)
        elif mnem.startswith("j"):
            op = "JUMP" if mnem == "jmp" else "JCC"
            if op == "JCC" and last_flags is not None:
                args.append(last_flags)
        elif mnem == "call":
            op = "CALL"
            call_args = []
            for reg in CALL_ARG_REGS:
                if reg in last_by_reg:
                    call_args.append(last_by_reg[reg])
                    n = ir.nodes.get(last_by_reg[reg])
                    if n and n.op == "ADDR_FRAME" and n.memory_identity and n.memory_identity.slot is not None:
                        pointee = memssa.def_for_frame_slot(n.memory_identity.slot)
                        if pointee is not None:
                            call_args.append(pointee)
            args = call_args or args
        elif mnem == "ret":
            op = "RETURN"
            args = [last_by_reg["rax"]] if "rax" in last_by_reg else args
        if op is None:
            op = "UNRESOLVED"
            diag["unresolved_instructions"] += 1

        # LEA is address arithmetic, never a memory load.  V9 handles both
        # direct frame addresses and exact absolute/reg+displacement expressions
        # so encoded-direct JMPs can fold without using observed targets.
        lea_off = _lea_rsp_offset(ins) if mnem == "lea" else None
        if lea_off is not None and written_exact:
            boundary_meta = row.get("_v9_frame_boundary_access")
            if isinstance(boundary_meta, dict) and boundary_meta.get("kind") == "FRAME_BOUNDARY":
                node = ir.add(
                    "FRAME_BOUNDARY_ADDR", 64, args=(), proof="ALGEBRAIC_PROVEN",
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), validation=validation,
                    text=ins, region=region, metadata=dict(boundary_meta),
                )
            else:
                node = ir.add(
                    "ADDR_FRAME", 64, args=(), proof="ALGEBRAIC_PROVEN",
                    memory_identity=MemoryIdentity("FRAME_LOCAL", frame.frame_id, lea_off),
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), validation=validation,
                    text=ins, region=region,
                )
        elif mnem == "lea" and written_exact:
            parsed = parse_memory_operand(_split_operands(ins)[1] if len(_split_operands(ins)) > 1 else "")
            if parsed is not None and parsed.get("base") == "rip":
                node = _lea_address_node_v12(row, ir, rip, idx, frame.tid, region, read_reg_node)
                diag["lea_address_expressions"] += 1
            else:
                node = _lea_address_node_v12(row, ir, rip, idx, frame.tid, region, read_reg_node)
                if node in ir.nodes and ir.nodes[node].op != "UNRESOLVED_ADDRESS":
                    diag["lea_address_expressions"] += 1
        else:
            # INC/DEC have implicit constant one.
            if mnem in {"inc", "dec"}:
                args.append(ir.const(width, 1))
            while op in BINARY_OPS and len(args) < 2:
                args.append(ir.add(
                    "UNKNOWN_INPUT", width, proof="UNKNOWN",
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),),
                    region=region, text=f"unresolved operand of {ins}",
                    metadata={"reason": "BINARY_OPERAND_UNOBSERVED", "instruction": ins,
                              "operator": op},
                ))
            node = ir.make(
                op, width, args=args[:6], validation=validation,
                origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=ins,
                region=region,
            )

        # Preserve the exact compact source context for unresolved-leaf reports.
        # This is metadata only and does not participate in value interning.
        if mnem == "mul" and mul_high_node is not None:
            pair = ir.nodes[mul_high_node].metadata.get("pair_id")
            ir.nodes[node].metadata.update({"pair_id": pair, "pair_role": "low", "pair_nodes": [node, mul_high_node], "low_op": "UMUL_LOW", "high_op": "UMUL_HIGH",
                                              "flag_policy": "CF_OF_FROM_HIGH_ONLY", "other_flags": "UNKNOWN"})
            ir.nodes[mul_high_node].metadata["pair_nodes"] = [node, mul_high_node]
        if node in ir.nodes:
            ir.nodes[node].metadata.setdefault("source_row", row)
            ir.nodes[node].metadata.setdefault("read_regs", list(row.get("read_regs") or []))
            ir.nodes[node].metadata.setdefault("writes", list(row.get("written_regs") or []))

        # PUSHFQ/POPFQ are state edges, not opaque memory instructions.  Keeping
        # the edge in the graph makes flag restoration visible to every consumer.
        if mnem in {"pushfq", "pushfd"}:
            node = ir.add("SAVE_FLAGS", 1, args=((last_flags,) if last_flags is not None else ()),
                          proof=ir.nodes[last_flags].proof if last_flags in ir.nodes else "TRACE_ONLY",
                          origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=ins,
                          region=region, metadata={"canonical": "SAVE_FLAGS"})
            saved_flags.append(node)
            ir.roots.add(node)
            diag["SAVE_FLAGS"] += 1
        elif mnem in {"popfq", "popfd"}:
            restored = saved_flags.pop() if saved_flags else None
            node = ir.add("RESTORE_FLAGS", 1, args=((restored,) if restored is not None else ()),
                          proof=ir.nodes[restored].proof if restored in ir.nodes else "TRACE_ONLY",
                          origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=ins,
                          region=region, metadata={"canonical": "RESTORE_FLAGS", "unmatched": restored is None})
            last_flags = restored
            ir.roots.add(node)
            diag["RESTORE_FLAGS"] += 1

        # Architectural flag provenance.  Crucially, every instruction known to
        # write flags either installs a modeled producer or an explicit UNKNOWN;
        # stale flags are never allowed to flow through a clobber.  MOV/LEA/NOT
        # are absent here because they preserve flags.
        if mnem in {"pushfq", "pushfd", "popfq", "popfd"}:
            pass
        elif op in {"FLAGS", "FLAGS_BITTEST"}:
            last_flags = node
        elif mnem in {"and", "or", "xor"}:
            last_flags = ir.add(
                "FLAGS_LOGIC", 1, args=(node,), proof=ir.nodes[node].proof,
                origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=ins, region=region,
                metadata={"mnem": mnem, "value_width": width},
            )
        elif mnem in {"shl", "sal", "shr", "sar"}:
            # args are the pre-write operand and count; node is the shifted result.
            if len(args) >= 2:
                count_const = _const_node_value(ir, args[1])
                mask_count = 0x3F if width >= 64 else 0x1F
                if count_const is not None and (int(count_const) & mask_count) == 0:
                    pass  # x86 shift-by-zero preserves all flags
                else:
                    last_flags = ir.add(
                        "FLAGS_SHIFT", 1, args=(args[0], args[1], node),
                        proof=proof_min(ir.nodes.get(args[0]).proof if ir.nodes.get(args[0]) else "TRACE_ONLY", ir.nodes[node].proof),
                        origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=ins, region=region,
                        metadata={"mnem": mnem, "value_width": width},
                    )
            else:
                last_flags = ir.add(
                    "UNKNOWN_FLAGS", 1, proof="TRACE_ONLY",
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=f"flags after {ins}", region=region,
                )
        elif mnem == "mul" and mul_high_node is not None:
            last_flags = ir.add("UNKNOWN_FLAGS", 1, proof="TRACE_ONLY", origin_rips=(rip,),
                                origin_indices=((frame.tid, idx),), text=f"flags after {ins}", region=region,
                                metadata={"cf_of_source": mul_high_node, "cf_of": "high != 0", "other_flags": "UNKNOWN"})
        elif mnem in FLAG_WRITER_MNEMS:
            # Conservative correctness fallback for writers whose full/partial
            # flag semantics are not modeled yet (ADD/IMUL/rotates/INC/...).
            last_flags = ir.add(
                "UNKNOWN_FLAGS", 1, proof="TRACE_ONLY",
                origin_rips=(rip,), origin_indices=((frame.tid, idx),), text=f"flags after {ins}", region=region,
            )

        # Memory definitions use the computed expression node as the stored value.
        for store in row.get("stores") or []:
            store_size = max(1, int(store.get("size") or 8))
            store_identity = memssa.classify(row, store)
            store_keys = memssa._byte_keys(store_identity, store_size)
            memssa.store(row, store, node, idx, rip, frame.tid, region)
            if active_loop is not None:
                # The store overwrites exactly these byte identities.  Avoid
                # snapshotting the growing MemorySSA map for every store.
                loop_changed_mem_keys.update(store_keys)

        if op in {"JCC", "JUMP", "CALL", "RETURN"}:
            ir.roots.add(node)
            diag[op] += 1

        # Register writes are based on semantic-event write sets, never operand position.
        written = [canonical_reg(x) for x in written_exact]
        if not written:
            written = [canonical_reg(x) for x in (row.get("changed_regs") or {}).keys()]
        if mnem == "call" and "rax" not in written:
            written.append("rax")
        exact_write_names = written_exact if written_exact else list((row.get("changed_regs") or {}).keys())
        if mnem == "call" and not any(canonical_reg(x) == "rax" for x in exact_write_names):
            exact_write_names.append("rax")
        for exact_name in exact_write_names:
            reg = canonical_reg(exact_name)
            if reg in {"rflags", "eflags"}:
                continue
            out_node = mul_high_node if mnem == "mul" and canonical_reg(exact_name) == "rdx" and mul_high_node is not None else node
            if mnem == "call" and reg == "rax":
                out_node = ir.add(
                    "CALL_RESULT", 64, args=(node,), proof="TRACE_ONLY",
                    origin_rips=(rip,), origin_indices=((frame.tid, idx),), region=region,
                    text=f"return of {ins}",
                )
                last_by_reg[reg] = out_node
            else:
                write_reg_node(exact_name, out_node, rip, idx, region)
            if active_loop is not None:
                loop_changed_regs.add(reg)

        pos += 1

    if active_loop is not None:
        close_loop(active_loop)

    recovery = semantic_recovery_pipeline(ir, bounded=bounded_recovery, level=recovery_level)
    diag["semantic_recovery_passes"] = len(recovery["pipeline"])
    diag["semantic_recovery_aliases"] = len(recovery["aliases"])
    diag["semantic_recovery_predicates"] = len(recovery["predicates"])
    diag["semantic_recovery_affine_nodes"] = len(recovery.get("affine_nodes", []))
    diag["semantic_recovery_boolean_nodes"] = len(recovery.get("boolean_nodes", []))
    diag["semantic_recovery_memory_clusters"] = len(recovery.get("memory_clusters", []))
    diag["semantic_recovery_state_slots"] = len(recovery["state_slots"])
    reachable = ir.reachable()
    diag["ast_total"] = len(ir.nodes)
    diag["ast_after_dce"] = len(reachable)
    diag["unresolved_roots"] = sum(1 for nid in reachable if ir.nodes[nid].op == "UNRESOLVED")
    diag["validation_mismatches"] = sum(1 for nid in reachable if ir.nodes[nid].validation == "MISMATCH")
    diag["unvalidated_nodes"] = sum(1 for nid in reachable if ir.nodes[nid].validation == "UNVALIDATED")
    diag["graph_invariant_failures"] = len(ir.graph_invariant_failures())
    diag["rotate_metrics"] = dict(recovery.get("shift_count_nf_stats", {}))
    diag["rotate_diagnostics"] = recovery.get("rotate_diagnostics", [])
    diag["bitvector_boolean_metrics"] = dict(recovery.get("bitvector_boolean_stats", {}))
    diag["gs_origin_rips"] = sorted({f"0x{rip:X}" for nid in reachable
                                      for rip in ir.nodes[nid].origin_rips
                                      if ir.nodes[nid].op == "GS_LOAD64"})
    diag["gs_field_zero_test_count"] = sum(1 for nid in reachable if ir.nodes[nid].op == "GS_FIELD_ZERO_TEST64")
    diag["gs_field_sign_test_count"] = sum(1 for nid in reachable if ir.nodes[nid].op == "GS_FIELD_SIGN_TEST64")
    diag["high32_zero_guard_count"] = sum(1 for nid in reachable if ir.nodes[nid].op == "HIGH32_ZERO_GUARD")
    diag["flag_projection_gap_count"] = len(recovery.get("flag_projection_gaps", []))
    diag["fixed_point_budget_exhausted"] = int(bool(recovery.get("fixed_point_budget_exhausted")))
    diag["proven_byte_view_count"] = len(recovery.get("proven_byte_views", []))
    diag["serial_byte_state_chain_count"] = len(recovery.get("serial_byte_state_chain_candidates", []))
    diag["dispatch_boundary_gap_count"] = len(recovery.get("dispatch_boundary_gaps", []))
    diag["cancellation_events"] = len(ir.cancellations)
    diag.update(memssa.stats)
    diag["frame_local_memdefs"] = sum(1 for d in ir.memory_defs if d.identity.kind == "FRAME_LOCAL")
    diag["external_memdefs"] = sum(1 for d in ir.memory_defs if d.identity.kind != "FRAME_LOCAL")
    return ir, diag, memssa


# ---------------------------------------------------------------------------
# Provenance / sensitivity exports
# ---------------------------------------------------------------------------

def node_input_name(node: SemNode) -> str:
    if node.op == "INPUT":
        return node.text or f"input_{node.id}"
    if node.op == "MEM_INPUT":
        mi = node.memory_identity
        if mi and mi.kind == "FRAME_LOCAL" and mi.slot is not None:
            return f"frame_input_{mi.slot:+#x}"
        if mi and mi.address is not None:
            return f"mem_input_0x{mi.address:X}"
        return f"mem_input_{node.id}"
    if node.op == "UNKNOWN_FLAGS":
        return f"unknown_flags@0x{node.origin_rips[0]:X}" if node.origin_rips else f"unknown_flags_{node.id}"
    if node.op == "LOOP_CARRY":
        reg = node.metadata.get("register")
        slot = node.metadata.get("memory_slot")
        loop_id = node.metadata.get("loop_id", "loop")
        if reg:
            return f"{loop_id}:{reg}_after_loop"
        if slot is not None:
            return f"{loop_id}:slot_{int(slot):+#x}_after_loop"
        return f"{loop_id}:carry_{node.id}"
    if node.op == "UNRESOLVED":
        return f"unresolved@0x{node.origin_rips[0]:X}" if node.origin_rips else f"unresolved_{node.id}"
    return node.text or f"node_{node.id}"


def _subgraph_nodes(ir: SemanticIR, root: int, stop_at_loop_carry: bool = True,
                    max_nodes: int | None = None, max_depth: int | None = None) -> set[int]:
    """Walk producer dependencies with optional report-only resource bounds."""
    seen: set[int] = set()
    todo: list[tuple[int, int]] = [(root, 0)]
    while todo and (max_nodes is None or len(seen) < max_nodes):
        nid, depth = todo.pop()
        if nid in seen or nid not in ir.nodes:
            continue
        seen.add(nid)
        node = ir.nodes[nid]
        if stop_at_loop_carry and node.op == "LOOP_CARRY":
            continue
        if max_depth is not None and depth >= max_depth:
            continue
        for arg in node.args:
            if arg not in seen:
                todo.append((arg, depth + 1))
    return seen


def _bounded_forward_slice(ir: SemanticIR, seeds: Iterable[int], max_nodes: int = 256,
                           max_depth: int = 32,
                           users: dict[int, Iterable[int]] | None = None) -> set[int]:
    """Follow observable users only within explicit resource bounds.

    ``users`` may be supplied by the caller.  V15 rebuilt the complete reverse
    index once per seed, an O(seeds * edges) regression.
    """
    if users is None:
        users = ir.users_index()
    stop_ops = {"CALL", "RETURN", "STORE_EXT", "JCC", "JUMP"}
    seen: set[int] = set()
    queue = deque((int(seed), 0) for seed in seeds if int(seed) in ir.nodes)
    queued = {nid for nid, _ in queue}
    while queue and len(seen) < max_nodes:
        nid, depth = queue.popleft()
        queued.discard(nid)
        if nid in seen or nid not in ir.nodes:
            continue
        seen.add(nid)
        node = ir.nodes[nid]
        if depth >= max_depth or node.op in stop_ops:
            continue
        for user in users.get(nid, ()):
            user = int(user)
            if user in seen or user in queued:
                continue
            if len(seen) + len(queue) >= max_nodes:
                break
            queue.append((user, depth + 1))
            queued.add(user)
    return seen


def _input_names_for_nodes(ir: SemanticIR, nodes: Iterable[int]) -> list[str]:
    names: set[str] = set()
    for nid in nodes:
        if nid not in ir.nodes:
            continue
        node = ir.nodes[nid]
        if node.op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY", "UNRESOLVED"}:
            names.add(node_input_name(node))
        else:
            for leaf in ir.leaves(nid):
                if leaf in ir.nodes:
                    names.add(node_input_name(ir.nodes[leaf]))
    return sorted(names)


def sensitivity_report(ir: SemanticIR) -> dict[str, Any]:
    roots = []
    global_effective: set[str] = set()
    global_canceled_local: set[str] = set()

    cancellation_rows = []
    for event in ir.cancellations:
        canceled_here = _input_names_for_nodes(ir, event.input_nodes)
        global_canceled_local.update(canceled_here)
        cancellation_rows.append({
            **asdict(event),
            "canceled_inputs_here": canceled_here,
        })

    for root in sorted(ir.roots, key=lambda nid: first_idx(ir.nodes[nid]) if nid in ir.nodes else 1 << 60):
        if root not in ir.nodes:
            continue
        subgraph = _subgraph_nodes(ir, root, stop_at_loop_carry=True)
        leaves = ir.leaves(root)
        effective = sorted({node_input_name(ir.nodes[n]) for n in leaves if n in ir.nodes})
        global_effective.update(effective)

        root_canceled: set[str] = set()
        cancellation_markers = []
        for nid in subgraph:
            node = ir.nodes[nid]
            if node.op != "CANCEL":
                continue
            cinputs = tuple(int(x) for x in node.metadata.get("canceled_input_nodes", []))
            cnames = _input_names_for_nodes(ir, cinputs)
            root_canceled.update(cnames)
            cancellation_markers.append({
                "node": nid,
                "reason": node.metadata.get("reason"),
                "origin_rips": [f"0x{x:X}" for x in node.origin_rips],
                "canceled_inputs": cnames,
            })

        roots.append({
            "root": root,
            "op": ir.nodes[root].op,
            "origin_rips": [f"0x{x:X}" for x in ir.nodes[root].origin_rips],
            "effective_inputs": effective,
            "canceled_inputs": sorted(root_canceled),
            "cancellation_markers": cancellation_markers,
            "constant_closed": not leaves and ir.nodes[root].op != "UNRESOLVED",
        })

    return {
        "effective_inputs": sorted(global_effective),
        "canceled_inputs": sorted(global_canceled_local),
        "globally_eliminated_inputs": sorted(global_canceled_local - global_effective),
        "cancellation_events": cancellation_rows,
        "roots": roots,
        "leaf_cache": ir.leaf_cache_stats(),
    }


def provenance_records(ir: SemanticIR, printer: "PseudoCPrinter") -> Iterable[dict[str, Any]]:
    for root in sorted(ir.roots, key=lambda nid: first_idx(ir.nodes[nid]) if nid in ir.nodes else 1 << 60):
        if root not in ir.nodes:
            continue
        node = ir.nodes[root]
        leaves = ir.leaves(root)
        yield {
            "root": root,
            "op": node.op,
            "proof": node.proof,
            "scope": node.scope,
            "origin_rips": [f"0x{x:X}" for x in node.origin_rips],
            "origin_indices": list(node.origin_indices),
            "expression": printer.expr(root, depth=10),
            "recovery": dict(node.metadata),
            "leaves": [{"id": n, "op": ir.nodes[n].op, "name": node_input_name(ir.nodes[n]), "proof": ir.nodes[n].proof} for n in sorted(leaves)],
        }


def dependency_slice(ir: SemanticIR, roots: Iterable[int], printer: "PseudoCPrinter") -> dict[str, Any]:
    roots = [int(x) for x in roots if int(x) in ir.nodes]
    nodes: set[int] = set()
    for root in roots:
        nodes.update(_subgraph_nodes(ir, root, stop_at_loop_carry=False))
    ordered = sorted(nodes, key=lambda nid: (first_idx(ir.nodes[nid]), nid))
    return {
        "roots": roots,
        "nodes": [
            {
                "id": nid,
                "op": ir.nodes[nid].op,
                "width": ir.nodes[nid].width,
                "args": list(ir.nodes[nid].args),
                "proof": ir.nodes[nid].proof,
                "scope": ir.nodes[nid].scope,
                "origin_rips": [f"0x{x:X}" for x in ir.nodes[nid].origin_rips],
                "origin_indices": list(ir.nodes[nid].origin_indices),
                "expression": printer.expr(nid, depth=8),
                "recovery": dict(ir.nodes[nid].metadata),
                "input_name": node_input_name(ir.nodes[nid]) if ir.nodes[nid].op in {"INPUT", "MEM_INPUT", "UNKNOWN_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY", "UNRESOLVED"} else None,
            }
            for nid in ordered
        ],
    }


# ---------------------------------------------------------------------------
# Pseudo-C renderer
# ---------------------------------------------------------------------------

class PseudoCPrinter:
    def __init__(self, ir: SemanticIR):
        self.ir = ir
        self.reachable = ir.reachable()
        self.use_count = Counter()
        self.users: dict[int, set[int]] = defaultdict(set)
        for nid in self.reachable:
            for arg in ir.nodes[nid].args:
                if arg in self.reachable:
                    self.use_count[arg] += 1
                    self.users[arg].add(nid)
        self.loop_carried_templates = {
            int(node.metadata["template_def"])
            for node in ir.nodes.values()
            if node.op == "LOOP_CARRY" and node.metadata.get("template_def") is not None
        }
        self.memo: dict[tuple[int, int], str] = {}

    def inlineable_memdef(self, ident: int) -> bool:
        node = self.ir.nodes.get(ident)
        if not node or node.op != "MEMDEF" or node.memory_identity is None:
            return False
        if node.memory_identity.kind != "FRAME_LOCAL" or ident in self.loop_carried_templates:
            return False
        # One-use frame-local SSA temporaries are representation noise.  Their
        # value is inlined at the use site; multi-use values keep a readable name.
        return self.use_count.get(ident, 0) <= 1

    def mem_name(self, mi: MemoryIdentity | None) -> str:
        if mi is None:
            return "mem_unknown"
        if mi.kind == "FRAME_LOCAL" and mi.slot is not None:
            sign = "p" if mi.slot >= 0 else "m"
            base = f"slot_{sign}{abs(mi.slot):X}"
            return f"{base}_v{mi.version}" if mi.version is not None else base
        if mi.address is not None:
            return f"mem_0x{mi.address:X}"
        return sanitize_ident(mi.kind.lower())

    def expr(self, ident: int, depth: int = 6) -> str:
        key = (ident, depth)
        if key in self.memo:
            return self.memo[key]
        node = self.ir.nodes.get(ident)
        if node is None:
            return f"bad_{ident}"
        if depth <= 0:
            node = self.ir.nodes.get(ident)
            # Cutoffs must remain stable across traversal order and must not
            # expose implementation temporary names such as op_value/tNNN.
            return f"v_{ident}"
        if node.op == "CONST":
            value = node.observed_value or 0
            out = f"0x{value:X}ULL" if node.width > 32 else f"0x{value:X}U"
        elif node.op == "INPUT":
            out = f"in_{sanitize_ident(node.text)}"
        elif node.op == "MEM_INPUT":
            out = self.mem_name(node.memory_identity)
        elif node.op == "PTR_TO_INT" and node.args:
            out = f"ptr_to_int({self.expr(node.args[0], depth-1)})"
        elif node.op == "FRAME_BOUNDARY_LOAD":
            index = self.expr(node.args[1], depth-1) if len(node.args) > 1 else "0"
            out = f"frame_boundary_load64({index})"
        elif node.op == "FRAME_PARENT_LOAD":
            index = self.expr(node.args[1], depth-1) if len(node.args) > 1 else "0"
            out = f"frame_parent_load64({index})"
        elif node.op == "FRAME_BOUNDARY_ADDR":
            out = "frame_boundary_addr()"
        elif node.op == "SAVED_ENTRY_RFLAGS":
            out = "saved_entry_rflags"
        elif node.op == "GS_LOAD64":
            out = "GS_LOAD64(segment=GS, offset=0x18)"
        elif node.op == "ADDR_PC" and len(node.args) >= 2:
            out = f"ADDR_PC({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op == "UNRESOLVED_ADDRESS":
            out = f"UNRESOLVED_ADDRESS({node.metadata.get('reason', 'unknown')})"
        elif node.op in {"BASE_OFFSET_LOAD32", "BASE_OFFSET_LOAD64"}:
            base = sanitize_ident(str(node.metadata.get("base_reg") or "base"))
            out = f"BASE_OFFSET_LOAD({base}, 0x{int(node.metadata.get('field_offset', 0)):X})"
        elif node.op in {"OBJECT_FIELD_LOAD32", "OBJECT_FIELD_LOAD64"}:
            out = f"OBJECT_FIELD_LOAD({self.expr(node.args[0], depth-1) if node.args else 'unknown'}, 0x{int(node.metadata.get('field_offset', 0)):X})"
        elif node.op == "MEMDEF":
            out = self.expr(node.args[0], depth-1) if self.inlineable_memdef(ident) and node.args else self.mem_name(node.memory_identity)
        elif node.op == "ADDR_FRAME":
            mi = node.memory_identity
            off = mi.slot if mi and mi.slot is not None else 0
            out = f"&frame[{off:+#x}]"
        elif node.op == "CALL_RESULT":
            out = f"callret_{ident}"
        elif node.op == "LOOP_CARRY":
            reg = node.metadata.get("register")
            slot = node.metadata.get("memory_slot")
            if reg:
                out = f"{sanitize_ident(reg)}_after_loop"
            elif slot is not None:
                sign = "p" if int(slot) >= 0 else "m"
                out = f"slot_{sign}{abs(int(slot)):X}_after_loop"
            else:
                out = f"loopcarry_{ident}"
        elif node.op == "CANCEL" and node.args:
            out = self.expr(node.args[0], depth-1)
        elif node.op == "UNKNOWN_FLAGS":
            out = f"UNKNOWN_FLAGS_0x{node.origin_rips[0]:X}()" if node.origin_rips else f"UNKNOWN_FLAGS_{ident}()"
        elif node.op in {"SAVE_FLAGS", "RESTORE_FLAGS"}:
            out = f"{node.op.lower()}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op in {"SAVE_PREDICATE_FLAGS", "RESTORE_PREDICATE_FLAGS"}:
            out = f"{node.op}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "BIT_TEST_PREDICATE" and len(node.args) >= 2:
            out = f"BIT_TEST({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op == "ZERO_TEST_PREDICATE" and node.args:
            sense = node.metadata.get("sense", "zero")
            cmp = "!= 0" if sense == "nonzero" else "== 0"
            out = f"ZERO_TEST{node.metadata.get('test_width', node.width)}({self.expr(node.args[0], depth-1)}) {cmp}"
        elif node.op == "GS_FIELD_ZERO_TEST64":
            out = f"GS_FIELD_ZERO_TEST64(0x{int(node.metadata.get('offset', 0x18)):X})"
        elif node.op == "GS_FIELD_SIGN_TEST64":
            out = f"GS_FIELD_SIGN_TEST64(0x{int(node.metadata.get('offset', 0x18)):X})"
        elif node.op == "HIGH32_ZERO_GUARD" and node.args:
            out = f"HIGH32_ZERO_GUARD({self.expr(node.args[0], depth-1)})"
        elif node.op == "SIGN_TEST_PREDICATE" and node.args:
            out = f"SIGN_TEST{node.metadata.get('test_width', self.ir.nodes[node.args[0]].width)}({self.expr(node.args[0], depth-1)})"
        elif node.op == "PARITY_LOW8_PREDICATE" and node.args:
            out = f"PARITY_LOW8({self.expr(node.args[0], depth-1)})"
        elif node.op == "CMP_CF_PREDICATE" and len(node.args) == 2:
            out = f"ULT({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op == "CMP_OF_PREDICATE" and len(node.args) == 2:
            out = f"SUB_OVERFLOW({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op in {"UMUL_LOW", "UMUL_HIGH"}:
            out = f"{node.op}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "BOOL_TABLE":
            out = f"BOOL_TABLE_{int(node.metadata.get('truth_table_bits', 0)):X}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op in {"BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE", "GS_FIELD_ZERO_TEST64",
                         "GS_FIELD_SIGN_TEST64", "HIGH32_ZERO_GUARD", "SIGN_TEST_PREDICATE",
                         "PARITY_LOW8_PREDICATE", "CMP_CF_PREDICATE", "CMP_OF_PREDICATE",
                         "SAVE_PREDICATE_FLAGS", "RESTORE_PREDICATE_FLAGS", "AFFINE",
                         "BITSELECT", "XNOR"}:
            out = f"{node.op}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op.startswith("MACRO_"):
            name = node.op.removeprefix("MACRO_")
            out = f"{name}({', '.join(self.expr(a, depth - 1) for a in node.args)})"
        elif node.op in {"ADD", "SUB", "MUL", "AND", "OR", "XOR", "SHL", "LSHR", "ASHR"}:
            symbol = {"ADD": "+", "SUB": "-", "MUL": "*", "AND": "&", "OR": "|", "XOR": "^", "SHL": "<<", "LSHR": ">>", "ASHR": ">>s"}[node.op]
            out = f"({self.expr(node.args[0], depth-1)} {symbol} {self.expr(node.args[1], depth-1)})"
        elif node.op in {"ROL", "ROR"}:
            out = f"{node.op.lower()}{node.width}({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op == "NOT" and node.args:
            out = f"~({self.expr(node.args[0], depth-1)})"
        elif node.op == "NEG" and node.args:
            out = f"-({self.expr(node.args[0], depth-1)})"
        elif node.op in {"ZEXT", "SEXT"} and node.args:
            source_width = self.ir.nodes[node.args[0]].width
            out = f"{node.op.lower()}{source_width}_to_{node.width}({self.expr(node.args[0], depth-1)})"
        elif node.op in {"TRUNC8", "TRUNC16", "TRUNC32"} and node.args:
            bits = node.op.removeprefix("TRUNC")
            out = f"low{bits}({self.expr(node.args[0], depth-1)})"
        elif node.op == "ZEXT32" and node.args:
            source_width = self.ir.nodes[node.args[0]].width
            out = f"zext{source_width}_to_32({self.expr(node.args[0], depth-1)})"
        elif node.op in {"WRITE_LOW8", "WRITE_LOW16", "WRITE_LOW32"} and len(node.args) >= 2:
            bits = node.op.removeprefix("WRITE_LOW")
            out = f"write_low{bits}({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)})"
        elif node.op in {"FLAGS", "FLAGS_BITTEST", "FLAGS_LOGIC", "FLAGS_SHIFT"}:
            out = f"{node.op.lower()}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "SETCC":
            out = f"setcc({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "CMOVCC":
            out = f"cmovcc({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "SELECT":
            polarity = node.metadata.get("predicate_polarity") or node.metadata.get("selector_polarity")
            suffix = f" /* polarity={polarity} */" if polarity else ""
            out = f"select({', '.join(self.expr(a, depth-1) for a in node.args)}){suffix}"
        elif node.op == "BITSELECT" and len(node.args) >= 3:
            polarity = node.metadata.get("selector_polarity", "positive_true")
            out = f"bitselect({self.expr(node.args[0], depth-1)}, {self.expr(node.args[1], depth-1)}, {self.expr(node.args[2], depth-1)}) /* polarity={polarity} */"
        elif node.op == "AFFINE":
            terms = node.metadata.get("terms") or []
            pieces = []
            for term in terms:
                coeff = int(term.get("coefficient", 0))
                value = self.expr(int(term["node"]), depth - 1)
                pieces.append(f"({coeff} * {value})")
            bias = int(node.metadata.get("bias", 0))
            out = "(" + " + ".join(pieces + [f"0x{bias:X}"]) + ")"
        elif node.op == "XNOR" and len(node.args) == 2:
            out = f"~({self.expr(node.args[0], depth-1)} ^ {self.expr(node.args[1], depth-1)})"
        elif node.op in {"BOOL", "NOT_BOOL", "AND_BOOL", "OR_BOOL", "XOR_BOOL"}:
            out = f"{node.op.lower()}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        elif node.op == "UNRESOLVED":
            out = f"UNRESOLVED_0x{node.origin_rips[0]:X}()" if node.origin_rips else f"UNRESOLVED_{ident}()"
        else:
            out = f"{node.op.lower()}({', '.join(self.expr(a, depth-1) for a in node.args)})"
        self.memo[key] = out
        return out

    def statement_for(self, ident: int) -> str | None:
        node = self.ir.nodes[ident]
        if node.op == "MEMDEF":
            return f"{self.mem_name(node.memory_identity)} = {self.expr(node.args[0], 8)};"
        if node.op == "STORE_EXT":
            return f"STORE({self.mem_name(node.memory_identity)}, {self.expr(node.args[0], 8)});"
        if node.op == "CALL":
            target = node.text.strip() or "call"
            return f"CALL_OBSERVED(/* {target} */, {', '.join(self.expr(a, 5) for a in node.args)});"
        if node.op == "RETURN":
            return f"return {self.expr(node.args[0], 8) if node.args else '/* unknown */ 0'};"
        if node.op == "JCC":
            cond = self.expr(node.args[-1], 6) if node.args else "unknown_predicate"
            return f"IF_OBSERVED({cond}) /* {node.text} */;"
        if node.op == "JUMP":
            return f"GOTO_OBSERVED(/* {node.text} */);"
        if node.op in {"SAVE_FLAGS", "RESTORE_FLAGS"}:
            return f"{node.op}({', '.join(self.expr(a, 6) for a in node.args)});"
        if node.op == "LOOP":
            return None  # emitted structurally around its representative body
        return None

    def render(self, frame: V7Frame, loops: list[RepeatRegion], diag: Counter, observed: int, lowered: int, blocks: int) -> str:
        lines = [
            "/* V18 pseudo-C: semantic/audit artifact; not intended to compile. */",
            f"/* frame={frame.frame_id} tid={frame.tid} entry=0x{frame.target:X}",
            f" * observed_instructions={observed} rows_lowered={lowered} dynamic_blocks={blocks}",
            f" * reachable_semantic_ops={diag.get('ast_after_dce', 0)} macros_lowered={diag.get('macro_occurrences_lowered', 0)}",
            f" * unresolved_roots={diag.get('unresolved_roots', 0)} validation_mismatches={diag.get('validation_mismatches', 0)}",
            f" * logical_zero_arity_gaps={diag.get('zero_arity_gap_count', 0)} occurrences={diag.get('zero_arity_gap_occurrences', 0)} state_analyzer_candidates={diag.get('state_analyzer_candidate_count', 0)}",
            " */",
            "",
            f"pseudo_u64 fn_{frame.target:016X}_observed_path(void) {{",
        ]

        reachable = self.reachable
        # Memory definitions and observable control/effects are the statement backbone.
        statement_nodes = [
            nid for nid in reachable
            if self.ir.nodes[nid].op in {"MEMDEF", "STORE_EXT", "CALL", "RETURN", "JCC", "JUMP", "SAVE_FLAGS", "RESTORE_FLAGS"}
            and not (self.ir.nodes[nid].op == "MEMDEF" and self.inlineable_memdef(nid))
        ]
        statement_nodes.sort(key=lambda nid: (first_idx(self.ir.nodes[nid]), nid))
        loops_by_region = {x.region_id: x for x in loops}
        active_region = None
        for nid in statement_nodes:
            node = self.ir.nodes[nid]
            region = node.region
            if region != active_region:
                if active_region is not None:
                    lines.append("    }")
                    lines.append("")
                active_region = region
                if active_region is not None:
                    loop = loops_by_region.get(active_region)
                    count = loop.repeat_count if loop else "?"
                    lines.append(f"    /* structurally identical observed body; trip count is trace evidence */")
                    lines.append(f"    REPEAT_OBSERVED({count}) {{")
            stmt = self.statement_for(nid)
            if stmt:
                indent = "        " if active_region else "    "
                proof = node.proof
                suffix = f"  /* proof={proof} rip=0x{node.origin_rips[0]:X} */" if node.origin_rips else f"  /* proof={proof} */"
                lines.append(indent + stmt + suffix)
        if active_region is not None:
            lines.append("    }")

        # If RETURN was unresolved/missing in roots, preserve that uncertainty.
        if not any(self.ir.nodes[n].op == "RETURN" for n in statement_nodes):
            lines.append("    /* observed path has no reconstructed RETURN root yet */")
        lines.append("}")
        lines.append("")
        lines.append("/* MacroIR summary:")
        for kind, hits in self.ir.macro_hits.most_common():
            lines.append(f" * {kind}: {hits} occurrence(s), {self.ir.macro_raw_rows_collapsed[kind]} raw row(s) collapsed")
        if not self.ir.macro_hits:
            lines.append(" * none lowered in this frame")
        lines.append(" */")
        return "\n".join(lines) + "\n"



# ---------------------------------------------------------------------------
# V7 semantic compression + decision recovery
# ---------------------------------------------------------------------------

def _jcc_mnemonic(node: SemNode) -> str:
    return (str(node.text or "").strip().split(None, 1) or [""])[0].lower()


def _hex_target_from_text(text: str) -> int | None:
    m = re.search(r"\b0x([0-9a-f]+)\b", str(text or ""), re.I)
    return int(m.group(1), 16) if m else None


def _node_has_unknown_leaf(ir: SemanticIR, root: int) -> bool:
    for leaf in ir.leaves(root):
        node = ir.nodes.get(leaf)
        if node and node.op in {"UNKNOWN_FLAGS", "UNKNOWN_INPUT", "UNRESOLVED"}:
            return True
    return False


def _const_node_value(ir: SemanticIR, ident: int | None) -> int | None:
    if ident is None:
        return None
    value = ir.const_value(ident)
    if value is None:
        return None
    node = ir.nodes.get(ident)
    return int(value) & (MASK64 if (node.width if node else 64) >= 64 else (1 << (node.width if node else 64)) - 1)


def _even_parity8(value: int) -> int:
    return int(((value & 0xFF).bit_count() & 1) == 0)


def _jcc_from_flags(mnem: str, *, cf: int, pf: int, zf: int, sf: int, of: int) -> bool | None:
    m = mnem.lower()
    table = {
        "je": zf, "jz": zf,
        "jne": not zf, "jnz": not zf,
        "jc": cf, "jb": cf, "jnae": cf,
        "jnc": not cf, "jae": not cf, "jnb": not cf,
        "ja": (not cf) and (not zf), "jnbe": (not cf) and (not zf),
        "jbe": cf or zf, "jna": cf or zf,
        "js": sf, "jns": not sf,
        "jo": of, "jno": not of,
        "jp": pf, "jpe": pf,
        "jnp": not pf, "jpo": not pf,
        "jg": (not zf) and (sf == of), "jnle": (not zf) and (sf == of),
        "jge": sf == of, "jnl": sf == of,
        "jl": sf != of, "jnge": sf != of,
        "jle": zf or (sf != of), "jng": zf or (sf != of),
    }
    value = table.get(m)
    return None if value is None else bool(value)


def _logic_flags(value: int, width: int) -> dict[str, int]:
    width = max(1, min(64, int(width or 64)))
    mask = (MASK64 if width >= 64 else (1 << width) - 1)
    value &= mask
    return {
        "cf": 0,
        "pf": _even_parity8(value),
        "zf": int(value == 0),
        "sf": int(bool(value & (1 << (width - 1)))),
        "of": 0,
    }


def _sub_flags(a: int, b: int, width: int) -> dict[str, int]:
    width = max(1, min(64, int(width or 64)))
    mask = (MASK64 if width >= 64 else (1 << width) - 1)
    sign = 1 << (width - 1)
    a &= mask
    b &= mask
    result = (a - b) & mask
    return {
        "cf": int(a < b),
        "pf": _even_parity8(result),
        "zf": int(result == 0),
        "sf": int(bool(result & sign)),
        "of": int(bool(((a ^ b) & (a ^ result) & sign))),
    }


def _jcc_from_partial_flags(mnem: str, known: dict[str, int]) -> bool | None:
    """Evaluate a JCC if its result is invariant over all unknown architectural flags."""
    names = ("cf", "pf", "zf", "sf", "of")
    unknown = [n for n in names if n not in known]
    results: set[bool] = set()
    for mask in range(1 << len(unknown)):
        vals = dict(known)
        for bit, name in enumerate(unknown):
            vals[name] = (mask >> bit) & 1
        result = _jcc_from_flags(mnem, **{n: int(vals[n]) for n in names})
        if result is None:
            return None
        results.add(bool(result))
        if len(results) > 1:
            return None
    return next(iter(results)) if results else None


def _known_flag_bits(ir: SemanticIR, cond: SemNode) -> tuple[dict[str, int], str | None]:
    """Return architecture-proved individual flag bits for a producer.

    V9 intentionally reasons per flag instead of treating FLAGS as one opaque
    value.  This captures identities such as TEST clearing CF/OF even when ZF/SF/PF
    still depend on unknown operands.
    """
    if cond.op == "MACRO_FLAGS" and cond.args:
        value = _const_node_value(ir, cond.args[0])
        if value is not None:
            return _logic_flags(value, ir.nodes[cond.args[0]].width), "constant logical MacroIR flags"

    if cond.op == "FLAGS" and len(cond.args) >= 2:
        flag_mnem = (str(cond.text or "").strip().split(None, 1) or [""])[0].lower()
        a_id, b_id = cond.args[0], cond.args[1]
        a = _const_node_value(ir, a_id)
        b = _const_node_value(ir, b_id)
        width = max(ir.nodes.get(a_id).width if ir.nodes.get(a_id) else 64,
                    ir.nodes.get(b_id).width if ir.nodes.get(b_id) else 64)
        if flag_mnem == "test":
            # Intel TEST always clears CF and OF, regardless of operands.
            known = {"cf": 0, "of": 0}
            reason = "TEST architecturally clears CF/OF"
            if a == 0 or b == 0:
                known.update(_logic_flags(0, width))
                reason = "TEST operand is algebraic zero"
            elif a is not None and b is not None:
                known.update(_logic_flags(a & b, width))
                reason = "constant TEST operands"
            return known, reason
        if flag_mnem == "cmp":
            if a_id == b_id:
                return _sub_flags(0, 0, width), "CMP identical operands"
            if a is not None and b is not None:
                return _sub_flags(a, b, width), "constant CMP operands"

    if cond.op == "FLAGS_LOGIC" and cond.args:
        value_id = cond.args[0]
        value = _const_node_value(ir, value_id)
        width = int(cond.metadata.get("value_width") or (ir.nodes.get(value_id).width if ir.nodes.get(value_id) else 64))
        known = {"cf": 0, "of": 0}
        reason = f"{str(cond.metadata.get('mnem') or 'logical').upper()} architecturally clears CF/OF"
        if value is not None:
            known.update(_logic_flags(value, width))
            reason = "constant logical result"
        return known, reason

    if cond.op == "FLAGS_SHIFT" and len(cond.args) >= 3:
        src_id, count_id, result_id = cond.args[:3]
        mnem = str(cond.metadata.get("mnem") or "").lower()
        width = int(cond.metadata.get("value_width") or (ir.nodes.get(result_id).width if ir.nodes.get(result_id) else 64))
        width = max(1, min(64, width))
        count = _const_node_value(ir, count_id)
        src = _const_node_value(ir, src_id)
        result = _const_node_value(ir, result_id)
        known: dict[str, int] = {}
        reasons: list[str] = []
        if result is not None:
            lf = _logic_flags(result, width)
            known.update({k: lf[k] for k in ("pf", "zf", "sf")})
            reasons.append("constant shift result")
        if count is not None:
            eff = int(count) & (0x3F if width >= 64 else 0x1F)
            if eff:
                if src is not None:
                    smask = MASK64 if width >= 64 else (1 << width) - 1
                    sval = int(src) & smask
                    if mnem in {"shr", "sar"} and eff <= width:
                        known["cf"] = (sval >> (eff - 1)) & 1
                    elif mnem in {"shl", "sal"} and eff <= width:
                        known["cf"] = (sval >> (width - eff)) & 1
                if eff == 1:
                    if mnem == "shr" and src is not None:
                        known["of"] = (int(src) >> (width - 1)) & 1
                    elif mnem == "sar":
                        known["of"] = 0
                    elif mnem in {"shl", "sal"} and result is not None and "cf" in known:
                        known["of"] = ((int(result) >> (width - 1)) & 1) ^ known["cf"]
                reasons.append(f"{mnem.upper()} count={eff}")
        return known, "; ".join(reasons) if reasons else f"{mnem.upper()} flag producer"

    if cond.op == "FLAGS_BITTEST" and len(cond.args) >= 2:
        value = _const_node_value(ir, cond.args[0])
        bit = _const_node_value(ir, cond.args[1])
        if value is not None and bit is not None:
            return {"cf": int(bool((value >> (bit & 63)) & 1))}, "constant BT carry"
    return {}, None


def _constant_jcc(ir: SemanticIR, jcc: SemNode) -> tuple[bool | None, str | None]:
    """Return an algebraically/architecturally proved JCC result when possible.

    Unlike V8, V9 can prove a branch from only the flag bits it actually consumes.
    Example: TEST rdx,rax leaves ZF data-dependent but *always* sets CF=OF=0, so
    JAE is always true, JB is always false, JNO is always true and JO is always false.
    """
    if not jcc.args:
        return None, None
    cond = ir.nodes.get(jcc.args[-1])
    if cond is None:
        return None, None
    if jcc.metadata.get("condition_projection"):
        direct = _constant_operand(ir, cond.id)
        if direct is not None:
            return bool(direct), str(jcc.metadata.get("condition_projection_reason") or
                                     "consumer-aware final predicate folded to constant")
        return None, None
    if cond.op in {"BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE"}:
        source = ir.nodes.get(cond.metadata.get("source_flags"))
        if source is not None:
            proxy = SemNode(jcc.id, jcc.op, jcc.width, (source.id,), text=jcc.text)
            return _constant_jcc(ir, proxy)
    known, reason = _known_flag_bits(ir, cond)
    if not known:
        return None, None
    value = _jcc_from_partial_flags(_jcc_mnemonic(jcc), known)
    if value is None:
        return None, None
    bits = ",".join(f"{k.upper()}={v}" for k, v in sorted(known.items()))
    detail = reason or "known architectural flag bits"
    return bool(value), f"{detail} [{bits}]"


def _decision_dependency_class(inputs: list[str], contains_unknown: bool) -> str:
    if contains_unknown:
        return "MODEL_GAP_DEPENDENT"
    if any(x.startswith("loop_") for x in inputs):
        return "LOOP_CARRY_DEPENDENT"
    if inputs:
        # This is a surviving symbolic dependency, not yet a mathematical
        # sensitivity proof.  V9 preserves that distinction explicitly.
        return "SYMBOLIC_INPUT_DEPENDENT"
    return "DERIVED_STATE_NO_EXTERNAL_LEAVES"


def load_address_hints(path: Path | None) -> dict[int, dict[str, Any]]:
    """Load navigation-only user/research hints.  Never authorizes folding."""
    if path is None or not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    out: dict[int, dict[str, Any]] = {}
    items = raw.get("addresses", raw) if isinstance(raw, dict) else {}
    if isinstance(items, dict):
        for key, value in items.items():
            try:
                addr = int(str(key), 0)
            except Exception:
                try:
                    addr = int(str(key), 16)
                except Exception:
                    continue
            if isinstance(value, str):
                value = {"name": value}
            if isinstance(value, dict):
                row = dict(value)
                row.setdefault("source", "USER_HINT_UNVERIFIED")
                out[addr] = row
    return out



def load_semantic_findings(path: Path | None) -> dict[str, Any]:
    """Load project/research semantic findings without silently upgrading proof.

    The sidecar is intentionally separate from the generic reducer.  A finding may
    annotate/collapse presentation only when its own `semantic_equivalence` field
    says PROVEN; candidate findings remain visible decisions.  This keeps manually
    recovered static structure auditable instead of hard-coding target-specific
    RIPs into the algebraic engine.
    """
    if path is None or not path.exists():
        return {"width_specializations": {}, "phase_boundaries": []}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"width_specializations": {}, "phase_boundaries": []}
    width: dict[int, dict[str, Any]] = {}
    src = raw.get("width_specializations", {}) if isinstance(raw, dict) else {}
    if isinstance(src, list):
        src = {str(x.get("jcc_rip")): x for x in src if isinstance(x, dict)}
    if isinstance(src, dict):
        for key, rec in src.items():
            if not isinstance(rec, dict):
                continue
            try:
                rip = int(str(rec.get("jcc_rip", key)), 0)
            except Exception:
                try:
                    rip = int(str(rec.get("jcc_rip", key)), 16)
                except Exception:
                    continue
            row = dict(rec)
            row["jcc_rip"] = rip
            row.setdefault("source", "PROJECT_FINDING_CORROBORATED")
            row.setdefault("semantic_equivalence", "CANDIDATE")
            width[rip] = row
    boundaries: list[dict[str, Any]] = []
    for rec in raw.get("phase_boundaries", []) if isinstance(raw, dict) else []:
        if not isinstance(rec, dict):
            continue
        row = dict(rec)
        try:
            row["rip"] = int(str(row.get("rip")), 0)
        except Exception:
            try:
                row["rip"] = int(str(row.get("rip")), 16)
            except Exception:
                continue
        row.setdefault("source", "PROJECT_FINDING_CORROBORATED")
        boundaries.append(row)
    return {"width_specializations": width, "phase_boundaries": boundaries}


def bind_phase_boundaries_to_rows(rows: list[dict], findings: dict[str, Any]) -> list[dict[str, Any]]:
    by_rip: dict[int, int] = {}
    for row in rows:
        rip = parse_int(row.get("rip"))
        if rip is not None and rip not in by_rip:
            by_rip[rip] = int(row.get("idx", 0))
    out: list[dict[str, Any]] = []
    for rec in findings.get("phase_boundaries", []) or []:
        rip = int(rec.get("rip"))
        if rip not in by_rip:
            continue
        row = dict(rec)
        row["idx"] = by_rip[rip]
        out.append(row)
    return sorted(out, key=lambda x: (int(x.get("idx", 0)), int(x.get("rip", 0))))

class CompactPseudoCPrinter(PseudoCPrinter):
    """Human-oriented view over the same proof-aware V7 SemIR.

    This printer is intentionally presentation-only: it can inline SSA stack
    temporaries, canonicalize exact macro identities and name predicates, but
    it never changes the underlying audit IR/proof tags.
    """

    def __init__(self, ir: SemanticIR, control_by_idx: dict[tuple[int, int], Any] | None = None, address_hints: dict[int, dict[str, Any]] | None = None, semantic_call_map: dict[int, str] | None = None, width_specializations: dict[int, dict[str, Any]] | None = None, phase_boundaries: list[dict[str, Any]] | None = None):
        super().__init__(ir)
        self.control_by_idx = control_by_idx or {}
        self.address_hints = address_hints or {}
        self.semantic_call_map = semantic_call_map or {}
        self.width_specializations = width_specializations or {}
        self.phase_boundaries = sorted(phase_boundaries or [], key=lambda x: int(x.get("idx", 0)))
        self._cost_cache: dict[int, int] = {}
        self.predicate_names: dict[int, str] = {}
        self.compression_stats: Counter = Counter()
        self.shared_value_names: dict[int, str] = {}
        self.shared_predicate_names: dict[int, str] = {}
        self._materializing: set[int] = set()
        for nid in sorted(self.reachable):
            node = ir.nodes[nid]
            if (self.use_count.get(nid, 0) >= 2 and self.node_cost(nid) >= 8
                    and node.op not in {"CONST", "INPUT", "MEM_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY", "UNRESOLVED", "COPY", "CANCEL"}
                    and nid not in ir.roots):
                self.shared_value_names[nid] = f"v_{nid}"
        pred_consumers: dict[int, list[int]] = defaultdict(list)
        for nid in sorted(self.reachable):
            node = ir.nodes[nid]
            if node.op in {"JCC", "SETCC", "SELECT"} and node.args:
                pred_consumers[node.args[-1]].append(nid)
        for cond, consumers in pred_consumers.items():
            if len(consumers) >= 2:
                fp = ir.nodes[cond].metadata.get("truth_table_fingerprint") or ir.nodes[cond].metadata.get("predicate_fingerprint") or str(cond)
                name = f"pred_bundle_{sanitize_ident(str(fp)[:16])}"
                for consumer in consumers:
                    self.shared_predicate_names[consumer] = name
                ir.nodes[cond].metadata.update({"predicate_bundle_name": name, "predicate_consumers": consumers[:32]})
                self.compression_stats["shared_predicates_materialized"] += 1
        self.compression_stats["shared_values_materialized"] = len(self.shared_value_names)

    def hint_for_rip(self, rip: int | None) -> dict[str, Any] | None:
        return self.address_hints.get(rip) if rip is not None else None

    def node_cost(self, ident: int, seen: set[int] | None = None) -> int:
        if ident in self._cost_cache:
            return self._cost_cache[ident]
        seen = set() if seen is None else seen
        if ident in seen or ident not in self.ir.nodes:
            return 0
        seen.add(ident)
        node = self.ir.nodes[ident]
        if node.op in {"CONST", "INPUT", "MEM_INPUT", "UNKNOWN_FLAGS", "UNRESOLVED", "LOOP_CARRY", "ADDR_FRAME"}:
            cost = 1
        else:
            cost = 1 + sum(min(32, self.node_cost(a, set(seen))) for a in node.args)
        self._cost_cache[ident] = min(cost, 256)
        return self._cost_cache[ident]

    def inlineable_memdef(self, ident: int) -> bool:
        node = self.ir.nodes.get(ident)
        if not node or node.op != "MEMDEF" or node.memory_identity is None:
            return False
        if node.memory_identity.kind != "FRAME_LOCAL" or ident in self.loop_carried_templates:
            return False
        uses = self.use_count.get(ident, 0)
        if uses <= 1:
            return True
        value = node.args[0] if node.args else None
        if value is not None and self.ir.nodes.get(value) and self.ir.nodes[value].op == "NOT":
            if all(self.ir.nodes.get(u) and self.ir.nodes[u].op in {"MEMDEF", "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT32", "WRITE_LOW8", "WRITE_LOW16"} for u in self.users.get(ident, ())):
                self.compression_stats["complement_materializations_hidden"] += 1
                return True
        # Small aliases/boolean fragments are clearer inline even when reused a
        # few times.  Expensive multi-use expressions remain named SSA values.
        value = node.args[0] if node.args else None
        if value is not None and uses <= 4 and self.node_cost(value) <= 5:
            return True
        # A stack slot used only as another stack spill is representation noise.
        user_ops = {self.ir.nodes[u].op for u in self.users.get(ident, ()) if u in self.ir.nodes}
        if user_ops and user_ops <= {"MEMDEF", "TRUNC8", "TRUNC16", "TRUNC32", "ZEXT32", "WRITE_LOW8", "WRITE_LOW16"} and uses <= 4:
            return True
        return False

    def _macro_expr(self, ident: int, node: SemNode, depth: int) -> str | None:
        kind = node.op.removeprefix("MACRO_")
        details = node.metadata.get("details") or {}
        args = list(node.args)

        if kind == "XNOR64" and len(args) >= 2:
            return f"~({self.expr(args[0], depth-1)} ^ {self.expr(args[1], depth-1)})"
        if kind == "BOOLEAN_XOR" and len(args) >= 2:
            return f"({self.expr(args[0], depth-1)} ^ {self.expr(args[1], depth-1)})"
        if kind == "DEMORGAN_ROTATE64" and args:
            rk = str(details.get("rotate_kind") or "ror").lower()
            count = parse_int(details.get("count_operand"))
            if count is None:
                count = parse_int(details.get("second_count_expr"))
            if count is not None:
                return f"{rk}64({self.expr(args[0], depth-1)}, 0x{count & 63:X}U)"
        if kind == "AFFINE64" and args:
            coeff = details.get("coefficient")
            bias = self.expr(args[1], depth-1) if len(args) >= 2 else "0"
            if isinstance(coeff, int):
                body = f"((0x{coeff & MASK64:X}ULL * {self.expr(args[0], depth-1)}) + {bias})"
                return f"~({body})" if details.get("final_not") else body
        if kind == "MOD_CONST32" and args:
            imm = details.get("encoded_imm")
            if not isinstance(imm, int):
                imm = details.get("encoded_value")
            if isinstance(imm, int):
                return f"u32({self.expr(args[0], depth-1)} * 0x{imm & 0xFFFFFFFF:X}U)"
        if kind == "MOD_CONST64" and args:
            imm = details.get("encoded_value")
            if isinstance(imm, int):
                return f"({self.expr(args[0], depth-1)} * 0x{imm & MASK64:X}ULL)"
        if kind == "PREDICATE_EXTRACT" and args:
            shift = details.get("shift")
            mask = details.get("mask")
            if isinstance(shift, int) and isinstance(mask, int):
                base = f"({self.expr(args[0], depth-1)} >> 0x{shift:X}U)" if shift else self.expr(args[0], depth-1)
                if details.get("inverted"):
                    base = f"~({base})"
                return f"({base} & 0x{mask:X}ULL)"
            preds = details.get("predicates") or []
            if preds:
                spec = ",".join(f"{'!' if p.get('sense') == 'zero' else ''}{p.get('source_bit')}->{p.get('out_bit')}" for p in preds)
                return f"pack_predicate_bits({self.expr(args[0], depth-1)}, \"{spec}\")"
        if kind == "BIT_TEST_BOOL" and args:
            bit = details.get("bit")
            if not isinstance(bit, int):
                bit = details.get("bit_index")
            if isinstance(bit, int):
                return f"bit({self.expr(args[0], depth-1)}, {bit})"
        if kind == "BITSELECT64" and len(args) >= 3:
            return f"bitselect({self.expr(args[0], depth-1)}, {self.expr(args[1], depth-1)}, {self.expr(args[2], depth-1)})"
        if kind == "SPARSE_CROSS_PRODUCT" and len(args) >= 2:
            return f"predicate_product({self.expr(args[0], depth-1)}, {self.expr(args[1], depth-1)})"
        if kind == "CONTRADICTORY_SIGN_ZERO":
            return "0"
        return None

    def statement_for(self, ident: int) -> str | None:
        node = self.ir.nodes[ident]
        if node.op == "SAVE_FLAGS" and node.metadata.get("predicate_state_node") is not None:
            return "SAVE_PREDICATE_FLAGS();"
        if node.op == "RESTORE_FLAGS" and node.metadata.get("predicate_state_node") is not None:
            suffix = " /* DEAD_PREDICATE_RESTORE */" if node.metadata.get("dead_predicate_restore") else ""
            return f"RESTORE_PREDICATE_FLAGS();{suffix}"
        return super().statement_for(ident)

    def _affine_text(self, node: SemNode, depth: int) -> str:
        fnv = node.metadata.get("fnv_prime_factorization")
        if isinstance(fnv, dict) and fnv.get("factored_terms"):
            def signed_piece(mult: int, text: str) -> str:
                if mult == 1:
                    return text
                if mult == -1:
                    return f"-({text})"
                return f"{mult} * ({text})"

            fnv_args = [
                signed_piece(int(term.get("multiplier", 0)), self.expr(int(term["node"]), depth - 1))
                for term in fnv.get("factored_terms", [])
                if int(term.get("multiplier", 0)) != 0
            ]
            bias_mult = fnv.get("bias_multiplier")
            if bias_mult not in (None, 0):
                fnv_args.append(str(int(bias_mult)))
            factored_text = f"FNV64_PRIME_LINEAR({', '.join(fnv_args)})"

            residual_pieces: list[str] = []
            for term in fnv.get("residual_terms", []):
                coeff = int(term.get("signed_coefficient", _signed_width(int(term.get("coefficient", 0)), 64)))
                if coeff == 0:
                    continue
                value = self.expr(int(term["node"]), depth - 1)
                residual_pieces.append(signed_piece(coeff, value))
            residual_bias = int(fnv.get("residual_bias", 0) or 0)
            if residual_bias:
                residual_pieces.append(str(_signed_width(residual_bias, 64)))
            if not residual_pieces:
                self.compression_stats["fnv_prime_linear_groups_rendered"] += 1
                self.compression_stats["fnv_prime_terms_absorbed"] += int(fnv.get("factored_atom_count", 0))
                return factored_text
            self.compression_stats["fnv_prime_linear_groups_rendered"] += 1
            self.compression_stats["fnv_prime_terms_absorbed"] += int(fnv.get("factored_atom_count", 0))
            return "(" + factored_text + " + " + " + ".join(residual_pieces) + ")"

        terms = [(int(t.get("coefficient", 0)), int(t["node"])) for t in node.metadata.get("terms", []) if int(t.get("coefficient", 0))]
        bias = int(node.metadata.get("bias", 0))
        common = abs(bias)
        for coeff, _ in terms:
            common = math.gcd(common, abs(coeff))
        factor = ""
        if common > 1 and all(bias % common == 0 and coeff % common == 0 for coeff, _ in terms):
            terms = [(coeff // common, nid) for coeff, nid in terms]
            bias //= common
            factor = f"{common} * "
        pieces = []
        for coeff, nid in terms:
            value = self.expr(nid, depth - 1)
            part = value if abs(coeff) == 1 else f"{abs(coeff)} * {value}"
            pieces.append(("-" if coeff < 0 else "") + part)
        if bias:
            pieces.append(("+ " if bias > 0 else "- ") + f"0x{abs(bias):X}U")
        body = " ".join(pieces) or "0"
        return f"({factor}({body}))" if factor else f"({body})"

    def expr(self, ident: int, depth: int = 7) -> str:
        key = (ident, depth)
        if key in self.memo:
            return self.memo[key]
        node = self.ir.nodes.get(ident)
        if node is None:
            return f"bad_{ident}"
        if depth <= 0:
            self.compression_stats["printer_cutoff_hits"] += 1
            return f"v_{ident}"
        if ident in self.shared_value_names and ident not in self._materializing:
            self.compression_stats["shared_value_reuses"] += 1
            return self.shared_value_names[ident]
        if node.op in BINARY_OPS and len(node.args) != 2:
            raise AssertionError(f"printer requires binary arity for {node.op} node {ident}: {node.args}")
        # Never emit fake zero-arity unary arithmetic either.
        if node.op in {"NOT", "NEG"} and len(node.args) != 1:
            rip = node.origin_rips[0] if node.origin_rips else 0
            out = f"UNRESOLVED_VALUE_0x{rip:X}_ARITY()"
            self.memo[key] = out
            self.compression_stats["zero_arity_render_hits"] += 1
            return out
        if node.op == "COPY" and node.args:
            out = self.expr(node.args[-1], depth-1)
            self.memo[key] = out
            self.compression_stats["copy_aliases_hidden"] += 1
            return out
        if node.op == "AFFINE":
            out = self._affine_text(node, depth)
            self.memo[key] = out
            return out
        if node.op.startswith("MACRO_"):
            special = self._macro_expr(ident, node, depth)
            if special is not None:
                self.memo[key] = special
                self.compression_stats["macro_expressions_canonicalized"] += 1
                return special
        return super().expr(ident, depth)

    def _flags_predicate(self, jcc: SemNode) -> str:
        if not jcc.args:
            return "UNKNOWN_PREDICATE()"
        cond_id = jcc.args[-1]
        cond = self.ir.nodes.get(cond_id)
        mnem = _jcc_mnemonic(jcc)
        if cond is None:
            return "UNKNOWN_PREDICATE()"
        if jcc.metadata.get("condition_projection"):
            direct = _constant_operand(self.ir, cond_id)
            if direct is not None:
                return "true" if direct else "false"
            return self.expr(cond_id, 6)
        if cond.op in {"BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE", "GS_FIELD_ZERO_TEST64", "GS_FIELD_SIGN_TEST64", "HIGH32_ZERO_GUARD", "SIGN_TEST_PREDICATE", "PARITY_LOW8_PREDICATE", "CMP_CF_PREDICATE", "CMP_OF_PREDICATE"}:
            return self.expr(cond_id, 6)
        if cond.op == "UNKNOWN_FLAGS":
            return self.expr(cond_id, 6)
        if cond.op == "MACRO_FLAGS" and cond.args:
            # Exact logical flags from the final XNOR AND: reuse the value.
            value = self.expr(cond.args[0], 6)
            if mnem in {"je", "jz"}: return f"({value} == 0)"
            if mnem in {"jne", "jnz"}: return f"({value} != 0)"
            if mnem == "js": return f"signbit64({value})"
            if mnem == "jns": return f"!signbit64({value})"
        if cond.op == "FLAGS_LOGIC" and cond.args:
            value = self.expr(cond.args[0], 6)
            if mnem in {"je", "jz"}: return f"({value} == 0)"
            if mnem in {"jne", "jnz"}: return f"({value} != 0)"
            if mnem == "js": return f"signbit64({value})"
            if mnem == "jns": return f"!signbit64({value})"
            if mnem in {"jc", "jb", "jnae", "jo"}: return "false"
            if mnem in {"jnc", "jae", "jnb", "jno"}: return "true"
        if cond.op == "FLAGS_SHIFT" and len(cond.args) >= 3:
            src = self.expr(cond.args[0], 6)
            count = self.expr(cond.args[1], 3)
            result = self.expr(cond.args[2], 6)
            shift_mnem = str(cond.metadata.get("mnem") or "").lower()
            width = int(cond.metadata.get("value_width") or 64)
            count_const = _const_node_value(self.ir, cond.args[1])
            if mnem in {"je", "jz"}: return f"({result} == 0)"
            if mnem in {"jne", "jnz"}: return f"({result} != 0)"
            if mnem == "js": return f"signbit64({result})"
            if mnem == "jns": return f"!signbit64({result})"
            if count_const is not None:
                eff = int(count_const) & (0x3F if width >= 64 else 0x1F)
                if eff and shift_mnem in {"shr", "sar"}:
                    cf = f"bit({src}, {eff - 1})"
                    if mnem in {"jc", "jb", "jnae"}: return cf
                    if mnem in {"jnc", "jae", "jnb"}: return f"!{cf}"
                if eff and shift_mnem in {"shl", "sal"}:
                    cf = f"bit({src}, {max(0, width - eff)})"
                    if mnem in {"jc", "jb", "jnae"}: return cf
                    if mnem in {"jnc", "jae", "jnb"}: return f"!{cf}"
            return f"cond_{mnem}(shift_flags_{shift_mnem}({src}, {count}, {result}))"
        if cond.op in {"FLAGS", "FLAGS_BITTEST"}:
            flag_mnem = (str(cond.text or "").strip().split(None, 1) or [""])[0].lower()
            a = self.expr(cond.args[0], 6) if cond.args else "?"
            b = self.expr(cond.args[1], 6) if len(cond.args) > 1 else "0"
            if flag_mnem == "cmp" and len(cond.args) >= 2:
                table = {
                    "je": f"({a} == {b})", "jz": f"({a} == {b})",
                    "jne": f"({a} != {b})", "jnz": f"({a} != {b})",
                    "jae": f"u_ge({a}, {b})", "jnb": f"u_ge({a}, {b})", "jnc": f"u_ge({a}, {b})",
                    "jb": f"u_lt({a}, {b})", "jnae": f"u_lt({a}, {b})", "jc": f"u_lt({a}, {b})",
                    "ja": f"u_gt({a}, {b})", "jnbe": f"u_gt({a}, {b})",
                    "jbe": f"u_le({a}, {b})", "jna": f"u_le({a}, {b})",
                    "jg": f"s_gt({a}, {b})", "jnle": f"s_gt({a}, {b})",
                    "jge": f"s_ge({a}, {b})", "jnl": f"s_ge({a}, {b})",
                    "jl": f"s_lt({a}, {b})", "jnge": f"s_lt({a}, {b})",
                    "jle": f"s_le({a}, {b})", "jng": f"s_le({a}, {b})",
                }
                if mnem in table:
                    return table[mnem]
            if flag_mnem == "test" and len(cond.args) >= 2:
                value = f"({a} & {b})"
                if mnem in {"je", "jz"}: return f"({value} == 0)"
                if mnem in {"jne", "jnz"}: return f"({value} != 0)"
                if mnem == "js": return f"signbit64({value})"
                if mnem == "jns": return f"!signbit64({value})"
            if cond.op == "FLAGS_BITTEST" and len(cond.args) >= 2:
                bitv = f"bit({a}, {b})"
                if mnem in {"jc", "jb", "jnae"}: return bitv
                if mnem in {"jnc", "jae", "jnb"}: return f"!{bitv}"
        return f"cond_{mnem}({self.expr(cond_id, 6)})"

    def predicate_name(self, ident: int) -> str:
        if ident not in self.predicate_names:
            node = self.ir.nodes[ident]
            rip = node.origin_rips[0] if node.origin_rips else ident
            self.predicate_names[ident] = f"pred_{rip:X}"
        return self.predicate_names[ident]

    def control_event(self, node: SemNode):
        if not node.origin_indices:
            return None
        tid, idx = node.origin_indices[0]
        return self.control_by_idx.get((tid, idx))

    def decision_record(self, ident: int) -> dict[str, Any]:
        node = self.ir.nodes[ident]
        event = self.control_event(node)
        target = getattr(event, "branchdest", None) if event is not None else _hex_target_from_text(node.text)
        actual = getattr(event, "actual_next_rip", None) if event is not None else None
        taken = None if target is None or actual is None else bool(actual == target)
        cond_id = node.args[-1] if node.args else None

        # Syntactic/provenance leaves describe what reached the original FLAGS
        # producer; effective inputs describe the final projected predicate.
        source_flags_id = node.metadata.get("source_flags_for_projection")
        syntactic_root = source_flags_id if isinstance(source_flags_id, int) else cond_id
        syntactic_inputs = _input_names_for_nodes(self.ir, (syntactic_root,)) if syntactic_root else []
        constant, constant_reason = _constant_jcc(self.ir, node)
        if constant is None and event is not None and getattr(event, "predicate_proof", "") == "ALGEBRAIC_PROVEN":
            event_constant = getattr(event, "predicate_constant", None)
            if event_constant is not None:
                constant = bool(event_constant)
                constant_reason = "collapse_jumps local proof: " + (getattr(event, "predicate_reason", "") or "constant flags")
        rip = node.origin_rips[0] if node.origin_rips else None
        width_spec = self.width_specializations.get(rip) if rip is not None else None
        if constant is not None:
            expr = "true" if constant else "false"
            effective_inputs: list[str] = []
            contains_unknown = False
            decision_class = "CONSTANT_PROVEN"
            constant_proof = "ALGEBRAIC_PROVEN"
            self.compression_stats["constant_predicates_proven"] += 1
        elif width_spec is not None:
            expr = str(width_spec.get("guard_expression") or self._flags_predicate(node))
            effective_inputs = syntactic_inputs
            contains_unknown = bool(cond_id is not None and _node_has_unknown_leaf(self.ir, cond_id))
            equivalence = str(width_spec.get("semantic_equivalence") or "CANDIDATE").upper()
            if equivalence == "PROVEN":
                decision_class = "WIDTH_SPECIALIZATION_PROVEN"
                self.compression_stats["width_specialization_predicates_proven"] += 1
            else:
                decision_class = "WIDTH_SPECIALIZATION_CANDIDATE"
                self.compression_stats["width_specialization_predicates_candidate"] += 1
            constant_proof = None
        else:
            expr = self._flags_predicate(node)
            effective_inputs = _input_names_for_nodes(self.ir, (cond_id,)) if cond_id else []
            contains_unknown = bool(cond_id is not None and _node_has_unknown_leaf(self.ir, cond_id))
            decision_class = _decision_dependency_class(effective_inputs, contains_unknown)
            constant_proof = None

        projected_producer = node.metadata.get("flags_producer_for_projection")
        flag_source = self.ir.nodes.get(projected_producer) if isinstance(projected_producer, int) else (self.ir.nodes.get(cond_id) if cond_id is not None else None)
        if flag_source is not None and flag_source.op in {
            "BIT_TEST_PREDICATE", "ZERO_TEST_PREDICATE", "GS_FIELD_ZERO_TEST64",
            "GS_FIELD_SIGN_TEST64", "SIGN_TEST_PREDICATE", "HIGH32_ZERO_GUARD",
            "PARITY_LOW8_PREDICATE", "CMP_CF_PREDICATE", "CMP_OF_PREDICATE",
        }:
            flag_source = self.ir.nodes.get(flag_source.metadata.get("source_flags")) or flag_source
        flag_source_rip = flag_source.origin_rips[0] if flag_source and flag_source.origin_rips else None
        flag_source_mnemonic = None
        if flag_source is not None:
            if flag_source.op == "FLAGS_SHIFT":
                flag_source_mnemonic = str(flag_source.metadata.get("mnem") or "").lower()
            elif flag_source.op == "FLAGS_LOGIC":
                flag_source_mnemonic = str(flag_source.metadata.get("mnem") or "").lower()
            elif flag_source.op in {"FLAGS", "FLAGS_BITTEST"}:
                flag_source_mnemonic = (str(flag_source.text or "").strip().split(None, 1) or [""])[0].lower()
        hint = self.hint_for_rip(rip)
        consistent = None if constant is None or taken is None else bool(constant == taken)
        return {
            "node_id": ident,
            "name": self.predicate_name(ident),
            "rip": f"0x{rip:X}" if rip is not None else None,
            "idx": node.origin_indices[0][1] if node.origin_indices else None,
            "mnemonic": _jcc_mnemonic(node),
            "predicate": expr,
            "proof": node.proof,
            "constant_value": constant,
            "constant_reason": constant_reason,
            "constant_proof": constant_proof,
            "decision_class": decision_class,
            "static_target": f"0x{target:X}" if target is not None else None,
            "actual_next_rip": f"0x{actual:X}" if actual is not None else None,
            "observed_taken": taken,
            "constant_matches_observation": consistent,
            "syntactic_inputs": syntactic_inputs,
            "effective_inputs": effective_inputs,
            "contains_unknown": contains_unknown,
            "flag_source_rip": f"0x{flag_source_rip:X}" if flag_source_rip is not None else None,
            "flag_source_mnemonic": flag_source_mnemonic,
            "predicate_recovered": bool(flag_source is not None and flag_source.op not in {"UNKNOWN_FLAGS", "UNKNOWN_INPUT", "UNRESOLVED"}),
            "width_specialization": width_spec,
            "semantic_behavioral": decision_class not in {"CONSTANT_PROVEN", "WIDTH_SPECIALIZATION_PROVEN"},
            "region": node.region,
            "hint": hint,
        }

    def dispatch_record(self, ident: int) -> dict[str, Any] | None:
        node = self.ir.nodes[ident]
        if node.op != "JUMP" or not node.args:
            return None
        if _hex_target_from_text(node.text) is not None:
            return None
        event = self.control_event(node)
        actual = getattr(event, "actual_next_rip", None) if event is not None else None
        selector = node.args[0]
        sn = self.ir.nodes.get(selector)
        rip = node.origin_rips[0] if node.origin_rips else None
        selector_inputs = _input_names_for_nodes(self.ir, (selector,))
        selector_unknown = _node_has_unknown_leaf(self.ir, selector)
        constant_target = _const_node_value(self.ir, selector)
        base_offset = _dispatch_base_offset_info(self.ir, selector)
        if base_offset is not None:
            width = int(base_offset["width"])
            mask = (1 << width) - 1
            offset = int(base_offset["offset"]) & mask
            base_observed = base_offset.get("base_observed")
            inferred_base = None if actual is None else (int(actual) - offset) & mask
            observed_selector = None if base_observed is None else (int(base_observed) + offset) & mask
            if observed_selector is not None and actual is not None:
                base_offset["observed_selector"] = observed_selector
                base_offset["matches_actual"] = bool(observed_selector == actual)
                base_offset["mismatch_delta"] = (int(actual) - observed_selector) & mask
                base_offset["status"] = (
                    "BASE_PLUS_OFFSET_OBSERVED_MATCH" if observed_selector == actual
                    else "BASE_PLUS_OFFSET_MODEL_GAP"
                )
            else:
                base_offset["observed_selector"] = observed_selector
                base_offset["matches_actual"] = None
                base_offset["mismatch_delta"] = None
                base_offset["status"] = "BASE_PLUS_OFFSET_NOT_COMPARABLE"
            base_offset["inferred_base_from_actual"] = inferred_base
            base_offset["inference_proof"] = "TRACE_DERIVED_FROM_ACTUAL_TARGET_MINUS_ALGEBRAIC_OFFSET" if inferred_base is not None else None
        if constant_target is not None:
            if actual is not None and constant_target == actual:
                dispatch_class = "ENCODED_DIRECT_VALIDATED"
            elif actual is not None and constant_target != actual:
                dispatch_class = "ENCODED_DIRECT_VALIDATION_MISMATCH"
            else:
                dispatch_class = "ENCODED_DIRECT_UNVALIDATED"
            effective_inputs: list[str] = []
            contains_unknown = False
            dependency_class = "CONSTANT_PROVEN"
        else:
            dispatch_class = "COMPUTED_DISPATCH"
            effective_inputs = selector_inputs
            contains_unknown = selector_unknown
            dependency_class = _decision_dependency_class(effective_inputs, contains_unknown)
        return {
            "node_id": ident,
            "rip": f"0x{rip:X}" if rip is not None else None,
            "idx": node.origin_indices[0][1] if node.origin_indices else None,
            "selector": self.expr(selector, 7),
            "selector_domain": list(sn.domain) if sn and sn.domain else None,
            "selector_constant": f"0x{constant_target:X}" if constant_target is not None else None,
            "dispatch_class": dispatch_class,
            "actual_target": f"0x{actual:X}" if actual is not None else None,
            "constant_matches_observation": None if constant_target is None or actual is None else bool(constant_target == actual),
            "mismatch_status": ("MISMATCH" if constant_target is not None and actual is not None and constant_target != actual
                                else "MATCH" if constant_target is not None and actual is not None else "NOT_COMPARABLE"),
            "calculated_selector": f"0x{constant_target:X}" if constant_target is not None else None,
            "proof": "ALGEBRAIC_PROVEN" if constant_target is not None else node.proof,
            "syntactic_inputs": selector_inputs,
            "effective_inputs": effective_inputs,
            "contains_unknown": contains_unknown,
            "dependency_class": dependency_class,
            "base_offset": base_offset,
            "dispatch_shape_class": (base_offset or {}).get("status") if base_offset else None,
            "region": node.region,
            "hint": self.hint_for_rip(rip),
        }

    def statement_for(self, ident: int) -> str | None:
        node = self.ir.nodes[ident]
        if node.op == "CALL" and ident in self.semantic_call_map:
            gid = self.semantic_call_map[ident]
            physical = _hex_target_from_text(node.text)
            target = f"0x{physical:X}" if physical is not None else "unknown"
            self.compression_stats["semantic_duplicate_call_occurrences"] += 1
            return f"SEMANTIC_CALL({gid}, /* physical_target={target} */ {', '.join(self.expr(a, 5) for a in node.args)});"
        if node.op == "JCC":
            name = self.predicate_name(ident)
            rec = self.decision_record(ident)
            observed = "?" if rec["observed_taken"] is None else ("true" if rec["observed_taken"] else "false")
            target = rec["static_target"] or "unknown"
            hint = rec.get("hint") or {}
            hint_text = f" hint={hint.get('name')}" if hint.get("name") else ""
            if rec.get("constant_value") is not None:
                value = "true" if rec["constant_value"] else "false"
                match = rec.get("constant_matches_observation")
                if match is False:
                    self.compression_stats["control_predicate_observation_mismatches"] += 1
                    return (f"/* CONTROL_PREDICATE_MISMATCH {name}: algebraic={value} observed={observed} "
                            f"mnem={rec.get('mnemonic')} branch_target={target} actual_next={rec.get('actual_next_rip')}; "
                            f"DO_NOT_FOLD; {rec.get('constant_reason')}{hint_text} */")
                self.compression_stats["opaque_constant_branches_elided"] += 1
                return f"/* OPAQUE_CONST_{value.upper()} {name}: branch_target={target} observed={observed}; {rec.get('constant_reason')}{hint_text} */"
            ws = rec.get("width_specialization") or {}
            if rec.get("decision_class") == "WIDTH_SPECIALIZATION_PROVEN":
                num = ws.get("numerator") or "numerator"
                div = ws.get("divisor") or "divisor"
                self.compression_stats["width_specialization_branches_elided"] += 1
                return (f"UDIVREM_WIDTH_SPECIALIZED({num}, {div});  /* {name}: guard={rec['predicate']} "
                        f"physical=DIV32/DIV64 semantic_equivalence=PROVEN observed_branch={observed} */")
            if rec.get("decision_class") == "WIDTH_SPECIALIZATION_CANDIDATE":
                self.compression_stats["width_specialization_candidates_kept"] += 1
                return (f"/* DIV_WIDTH_SPECIALIZATION_CANDIDATE {name}: guard={rec['predicate']} "
                        f"branch_target={target} observed={observed}; guard/operand equivalence not yet proven */\n"
                        f"bool {name} = {rec['predicate']};\nIF_OBSERVED({name});")
            bundle = self.shared_predicate_names.get(ident)
            if bundle:
                return f"IF_OBSERVED({bundle});  /* {name} uses shared predicate, class={rec['decision_class']} observed={observed}, branch_target={target}{hint_text} */"
            return f"bool {name} = {rec['predicate']};  /* class={rec['decision_class']} observed={observed}, branch_target={target}{hint_text} */\nIF_OBSERVED({name});"
        if node.op == "AFFINE":
            return f"{self._affine_text(node, 8)};"
        if node.op == "JUMP":
            direct = _hex_target_from_text(node.text)
            if direct is not None:
                self.compression_stats["direct_jumps_hidden"] += 1
                return None
            rec = self.dispatch_record(ident)
            selector = rec["selector"] if rec else (self.expr(node.args[0], 7) if node.args else "unknown_selector")
            target = rec["actual_target"] if rec else None
            sn = self.ir.nodes.get(node.args[0]) if node.args else None
            hint = (rec or {}).get("hint") or {}
            hint_text = f" hint={hint.get('name')}" if hint.get("name") else ""
            base_offset = (rec or {}).get("base_offset") or {}
            if base_offset:
                base_node = base_offset.get("base_node")
                base_expr = self.expr(int(base_node), 6) if isinstance(base_node, int) else "unknown_base"
                offset = int(base_offset.get("offset", 0))
                status = base_offset.get("status") or "BASE_PLUS_OFFSET"
                observed_base = base_offset.get("base_observed")
                inferred_base = base_offset.get("inferred_base_from_actual")
                delta = base_offset.get("mismatch_delta")
                extra = (
                    f" status={status}"
                    + (f" base_observed=0x{int(observed_base):X}" if observed_base is not None else "")
                    + (f" inferred_base=0x{int(inferred_base):X}" if inferred_base is not None else "")
                    + (f" mismatch_delta=0x{int(delta):X}" if delta not in (None, 0) else "")
                )
                return (f"DISPATCH_BASE_PLUS_OFFSET({base_expr}, 0x{offset:X}ULL);  "
                        f"/* actual_target={target or 'unknown'}{extra}{hint_text} */")
            if rec and str(rec.get("dispatch_class", "")).startswith("ENCODED_DIRECT_"):
                cls = rec.get("dispatch_class")
                self.compression_stats["encoded_direct_candidates"] += 1
                if cls == "ENCODED_DIRECT_VALIDATED":
                    self.compression_stats["encoded_direct_validated"] += 1
                    return f"/* ENCODED_DIRECT_VALIDATED -> {rec.get('selector_constant')} observed={target or 'unknown'}{hint_text} */"
                if cls == "ENCODED_DIRECT_VALIDATION_MISMATCH":
                    self.compression_stats["encoded_direct_mismatches"] += 1
                    return f"/* ENCODED_DIRECT_VALIDATION_MISMATCH calculated={rec.get('selector_constant')} observed={target or 'unknown'}{hint_text} */"
                self.compression_stats["encoded_direct_unvalidated"] += 1
                return f"/* ENCODED_DIRECT_UNVALIDATED calculated={rec.get('selector_constant')} observed=unknown{hint_text} */"
            if sn and sn.domain and len(sn.domain) <= 32:
                return f"SWITCH_OBSERVED({selector});  /* actual_target={target or 'unknown'} domain={list(sn.domain)}{hint_text} */"
            return f"DISPATCH_OBSERVED({selector});  /* actual_target={target or 'unknown'}{hint_text} */"
        return super().statement_for(ident)

    def render(self, frame: V7Frame, loops: list[RepeatRegion], diag: Counter, observed: int, lowered: int, blocks: int) -> str:
        lines = [
            "/* V18 compact pseudo-C: logical-value recovery; not intended to compile. */",
            f"/* frame={frame.frame_id} tid={frame.tid} entry=0x{frame.target:X}",
            f" * observed_instructions={observed} rows_lowered={lowered} dynamic_blocks={blocks}",
            f" * reachable_semantic_ops={diag.get('ast_after_dce', 0)} macros_lowered={diag.get('macro_occurrences_lowered', 0)}",
            f" * raw_reachable_unresolved_nodes={diag.get('raw_reachable_unresolved_nodes', diag.get('unresolved_roots', 0))} logical_unresolved_root_classes={diag.get('logical_unresolved_root_classes', 0)} physical_unresolved_origins={diag.get('physical_unresolved_origins', 0)}",
            f" * logical_zero_arity_gaps={diag.get('zero_arity_gap_count', 0)} occurrences={diag.get('zero_arity_gap_occurrences', 0)} state_analyzer_candidates={diag.get('state_analyzer_candidate_count', 0)}",
            " */",
            "/* FNV64_PRIME_LINEAR(...) = exact factor 0x100000001B3 * sum(args);",
            " * this is algebraic common-factor notation, NOT a proven FNV hash round. */",
            "", f"pseudo_u64 fn_{frame.target:016X}_observed_path(void) {{",
        ]
        reachable = self.reachable
        statement_nodes = [
            nid for nid in reachable
            if self.ir.nodes[nid].op in {"MEMDEF", "STORE_EXT", "CALL", "RETURN", "JCC", "JUMP"}
            and not (self.ir.nodes[nid].op == "MEMDEF" and self.inlineable_memdef(nid))
        ]
        statement_nodes.sort(key=lambda nid: (first_idx(self.ir.nodes[nid]), nid))
        loops_by_region = {x.region_id: x for x in loops}
        active_region = None
        emitted = 0
        boundary_i = 0
        for nid in sorted(self.shared_value_names, key=lambda n: (first_idx(self.ir.nodes[n]), n)):
            self._materializing.add(nid)
            lines.append(f"    pseudo_u64 {self.shared_value_names[nid]} = {self.expr(nid, 10)};  /* shared value fanout={self.use_count[nid]} cost={self.node_cost(nid)} */")
            self._materializing.discard(nid)
        bundles: dict[str, int] = {}
        for consumer, name in self.shared_predicate_names.items():
            bundles.setdefault(name, consumer)
        for name, consumer in sorted(bundles.items()):
            cond = self.ir.nodes[consumer].args[-1] if self.ir.nodes[consumer].args else None
            if cond is not None:
                lines.append(f"    bool {name} = {self._flags_predicate(self.ir.nodes[consumer])};  /* consumers={self.ir.nodes[cond].metadata.get('predicate_consumers', [])} */")
        for nid in statement_nodes:
            node = self.ir.nodes[nid]
            node_idx = first_idx(node)
            while boundary_i < len(self.phase_boundaries) and int(self.phase_boundaries[boundary_i].get("idx", 0)) <= node_idx:
                b = self.phase_boundaries[boundary_i]
                brip = int(b.get("rip", 0))
                bname = str(b.get("name") or "SEMANTIC_PHASE_BOUNDARY")
                bval = b.get("value")
                bval_text = f" value={bval}" if bval is not None else ""
                lines.append(f"    /* SEMANTIC_BOUNDARY {bname} @0x{brip:X}{bval_text}; {b.get('interpretation') or ''} */")
                boundary_i += 1
            region = node.region
            if region != active_region:
                if active_region is not None:
                    lines.append("    }")
                    lines.append("")
                active_region = region
                if active_region is not None:
                    loop = loops_by_region.get(active_region)
                    count = loop.repeat_count if loop else "?"
                    lines.append(f"    REPEAT_OBSERVED({count}) {{  /* structurally identical observed body */")
            stmt = self.statement_for(nid)
            if not stmt:
                continue
            indent = "        " if active_region else "    "
            proof = node.proof
            suffix = f"  /* proof={proof} rip=0x{node.origin_rips[0]:X} */" if node.origin_rips else f"  /* proof={proof} */"
            parts = stmt.splitlines()
            for pi, part in enumerate(parts):
                lines.append(indent + part + (suffix if pi == len(parts)-1 else ""))
            emitted += 1
        if active_region is not None:
            lines.append("    }")
        if not any(self.ir.nodes[n].op == "RETURN" for n in statement_nodes):
            lines.append("    /* observed path has no reconstructed RETURN root yet */")
        lines += ["}", "", "/* V18 compression summary:"]
        lines.append(f" * semantic statements emitted: {emitted}")
        lines.append(f" * named predicates: {len(self.predicate_names)}")
        byte_summary = self.ir.recovery_metadata.get("byte_recovery_summary", {})
        lines.append(f" * legacy_byte_fold_chains: {byte_summary.get('legacy_byte_fold_chains', 0)}; serial_byte_chain_candidates: {byte_summary.get('serial_chain_candidates', 0)}; proven_byte_views: {byte_summary.get('proven_byte_views', 0)}")
        for k, v in sorted(self.compression_stats.items()):
            lines.append(f" * {k}: {v}")
        lines.append(" */")
        self.compression_stats["semantic_statements_emitted"] = emitted
        self.compression_stats["named_predicates"] = len(self.predicate_names)
        return "\n".join(lines) + "\n"


def control_decision_records(ir: SemanticIR, printer: CompactPseudoCPrinter) -> list[dict[str, Any]]:
    out = []
    for nid in sorted(ir.roots, key=lambda n: (first_idx(ir.nodes[n]), n)):
        if ir.nodes[nid].op == "JCC":
            out.append(printer.decision_record(nid))
    return out


def dispatch_records(ir: SemanticIR, printer: CompactPseudoCPrinter) -> list[dict[str, Any]]:
    out = []
    for nid in sorted(ir.roots, key=lambda n: (first_idx(ir.nodes[n]), n)):
        rec = printer.dispatch_record(nid)
        if rec is not None:
            out.append(rec)
    return out


def _semantic_fingerprint_index(ir: SemanticIR) -> tuple[dict[int, str], dict[int, int], list[str]]:
    """Build structural node fingerprints + frame-token bitsets in one O(nodes+edges) pass.

    RIP is intentionally excluded from ordinary expression fingerprints.  It is
    retained for unresolved/unknown leaves where origin is part of the identity.
    Memory SSA *version numbers* are also excluded: the defining value fingerprint
    already captures semantics, while frame kind/slot preserves layout identity.
    """
    fp: dict[int, str] = {}
    token_bit: dict[str, int] = {}
    bit_token: list[str] = []
    frame_bits: dict[int, int] = {}

    def token_mask(token: str) -> int:
        bit = token_bit.get(token)
        if bit is None:
            bit = len(bit_token)
            token_bit[token] = bit
            bit_token.append(token)
        return 1 << bit

    def semantic_details(node: SemNode) -> tuple:
        details = node.metadata.get("details") if isinstance(node.metadata, dict) else None
        if not isinstance(details, dict):
            return ()
        keep = []
        for k, v in sorted(details.items()):
            lk = str(k).lower()
            if any(tag in lk for tag in ("rip", "idx", "address", "source_line")):
                continue
            if isinstance(v, (int, str, bool)) or v is None:
                keep.append((k, v))
        return tuple(keep)

    for nid in sorted(ir.nodes):
        node = ir.nodes[nid]
        arg_fp = tuple(fp.get(a, f"FWD:{a}") for a in node.args)
        bits = 0
        for a in node.args:
            bits |= frame_bits.get(a, 0)
        mi = node.memory_identity
        mem_id = None
        if mi is not None:
            mem_id = (mi.kind, mi.slot, mi.address)
            if mi.kind == "FRAME_LOCAL" and mi.slot is not None:
                bits |= token_mask(f"frame:{int(mi.slot):+#x}")
        if node.op in {"FRAME_BOUNDARY_LOAD", "FRAME_BOUNDARY_ADDR", "FRAME_PARENT_LOAD"}:
            sig = node.metadata.get("signature_id") if isinstance(node.metadata, dict) else None
            delta = node.metadata.get("delta") if isinstance(node.metadata, dict) else None
            tok = f"boundary:{sig or '?'}:{int(delta):+#x}" if isinstance(delta, int) else f"boundary:{sig or '?'}"
            bits |= token_mask(tok)
        leaf_identity: Any = None
        if node.op == "CONST":
            leaf_identity = ("const", node.width, node.observed_value)
        elif node.op == "INPUT":
            leaf_identity = ("input", node.text)
        elif node.op == "MEM_INPUT":
            leaf_identity = ("mem_input", mem_id)
        elif node.op in {"UNKNOWN_FLAGS", "UNKNOWN_INPUT", "UNRESOLVED"}:
            leaf_identity = (node.op, node.origin_rips[0] if node.origin_rips else None, node.text)
        elif node.op == "LOOP_CARRY":
            leaf_identity = ("loop_carry", node.metadata.get("register"), node.metadata.get("memory_slot"), node.region)
        payload = (
            node.op, node.width, arg_fp, mem_id, leaf_identity,
            tuple(node.domain) if node.domain else None,
            semantic_details(node),
        )
        fp[nid] = hashlib.blake2b(repr(payload).encode(), digest_size=16).hexdigest()
        frame_bits[nid] = bits
    return fp, frame_bits, bit_token


def semantic_call_groups(
    ir: SemanticIR,
    control_by_idx: dict[tuple[int, int], Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[int, str]]:
    """Group repeated semantic call operations without using physical RIP as primary identity.

    Key = normalized argument DAG + frame/boundary tokens + preceding computed-dispatch
    state + repeat region.  Raw call destination is *provenance only* because known
    duplicated operations may deliberately use different physical call targets.
    """
    control_by_idx = control_by_idx or {}
    fp, frame_bits, bit_token = _semantic_fingerprint_index(ir)

    def bits_to_tokens(bits: int) -> list[str]:
        out: list[str] = []
        while bits:
            low = bits & -bits
            bit = low.bit_length() - 1
            if bit < len(bit_token):
                out.append(bit_token[bit])
            bits ^= low
        return out

    buckets: dict[str, dict[str, Any]] = {}
    physical_targets_by_key: dict[str, set[int]] = defaultdict(set)
    node_to_key: dict[int, str] = {}
    last_dispatch_context = "ENTRY"
    ordered_roots = sorted(ir.roots, key=lambda n: (first_idx(ir.nodes[n]), n))
    for nid in ordered_roots:
        node = ir.nodes[nid]
        if node.op == "JUMP":
            selector_fp = fp.get(node.args[0], "NO_SELECTOR") if node.args else "DIRECT"
            event = None
            if node.origin_indices:
                tid, idx = node.origin_indices[0]
                event = control_by_idx.get((tid, idx))
            actual = getattr(event, "actual_next_rip", None) if event is not None else None
            # State identity uses selector semantics + observed target + semantic region,
            # never the jump instruction RIP itself.
            last_dispatch_context = hashlib.blake2b(
                repr((selector_fp, actual, node.region)).encode(), digest_size=12
            ).hexdigest()
            continue
        if node.op != "CALL":
            continue
        arg_fps = tuple(fp.get(a, f"ARG:{a}") for a in node.args)
        bits = 0
        for a in node.args:
            bits |= frame_bits.get(a, 0)
        frame_tokens = tuple(bits_to_tokens(bits))
        key_payload = (arg_fps, frame_tokens, last_dispatch_context, node.region)
        key = hashlib.blake2b(repr(key_payload).encode(), digest_size=12).hexdigest()
        event = None
        if node.origin_indices:
            tid, idx = node.origin_indices[0]
            event = control_by_idx.get((tid, idx))
        physical_target = getattr(event, "resolved", None) if event is not None else None
        if physical_target is None:
            physical_target = _hex_target_from_text(node.text)
        callsite_rip = node.origin_rips[0] if node.origin_rips else None
        rec = buckets.setdefault(key, {
            "group_id": f"callop_{key}",
            "semantic_key": key,
            "argument_fingerprints": list(arg_fps),
            "frame_tokens": list(frame_tokens),
            "dispatch_context": last_dispatch_context,
            "region": node.region,
            "physical_targets": [],
            "occurrences": [],
            "target_key_policy": "callsite RIP excluded from structural key; physical target retained as provenance. Cross-target matches are candidates until callee/opaque-trampoline equivalence is proven",
        })
        if physical_target is not None and physical_target not in physical_targets_by_key[key]:
            rec["physical_targets"].append(physical_target)
            physical_targets_by_key[key].add(physical_target)
        rec["occurrences"].append({
            "node_id": nid,
            "idx": node.origin_indices[0][1] if node.origin_indices else None,
            "rip": callsite_rip,
            "physical_target": physical_target,
        })
        node_to_key[nid] = key

    groups: list[dict[str, Any]] = []
    repeated_node_map: dict[int, str] = {}
    for key, rec in buckets.items():
        rec["occurrence_count"] = len(rec["occurrences"])
        rec["physical_target_count"] = len(rec["physical_targets"])
        rec["signature_duplicate"] = len(rec["occurrences"]) > 1
        # Same arguments/context are not sufficient to prove that different callees
        # have identical semantics.  Cross-target matches are surfaced as candidates
        # rather than silently rewritten as one call.
        rec["semantic_duplicate"] = len(rec["occurrences"]) > 1 and len(rec["physical_targets"]) <= 1
        rec["group_class"] = (
            "SEMANTIC_CALL_GROUP" if rec["semantic_duplicate"] else
            "CROSS_TARGET_SIGNATURE_CANDIDATE" if rec["signature_duplicate"] else
            "UNIQUE_CALL"
        )
        rec["physical_targets"] = [f"0x{x:X}" for x in rec["physical_targets"]]
        for occ in rec["occurrences"]:
            if occ.get("rip") is not None:
                occ["rip"] = f"0x{int(occ['rip']):X}"
            if occ.get("physical_target") is not None:
                occ["physical_target"] = f"0x{int(occ['physical_target']):X}"
        groups.append(rec)
        if rec["semantic_duplicate"]:
            gid = str(rec["group_id"])
            for occ in rec["occurrences"]:
                repeated_node_map[int(occ["node_id"])] = gid
    groups.sort(key=lambda r: (-int(r["occurrence_count"]), str(r["group_id"])))
    return groups, repeated_node_map

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def write_json(path: Path, value: Any, *, indent: int | None = 2, sort_keys: bool = False) -> None:
    """Stream one JSON value directly to disk (no giant intermediate string)."""
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=indent, sort_keys=sort_keys)
        stream.write("\n")


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    # Keep this helper compatible with callers that already have an iterable,
    # but do not build a second joined copy of the output in memory.
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True))
            stream.write("\n")


class JsonArrayWriter:
    """Incrementally write a JSON array without retaining all records."""

    def __init__(self, path: Path):
        self.stream = path.open("w", encoding="utf-8")
        self.first = True
        self.stream.write("[\n")

    def append(self, value: Any) -> None:
        if not self.first:
            self.stream.write(",\n")
        self.stream.write(json.dumps(value, sort_keys=True))
        self.first = False

    def close(self) -> None:
        self.stream.write("\n]\n")
        self.stream.close()


class JsonlWriter:
    """Incrementally write newline-delimited JSON."""

    def __init__(self, path: Path):
        self.stream = path.open("w", encoding="utf-8")

    def append(self, value: Any) -> None:
        self.stream.write(json.dumps(value, sort_keys=True))
        self.stream.write("\n")

    def close(self) -> None:
        self.stream.close()


class JsonObjectWriter:
    """Incrementally write a JSON object whose values are complete records."""

    def __init__(self, path: Path):
        self.stream = path.open("w", encoding="utf-8")
        self.first = True
        self.stream.write("{\n")

    def set(self, key: str, value: Any) -> None:
        if not self.first:
            self.stream.write(",\n")
        self.stream.write(json.dumps(str(key)))
        self.stream.write(":")
        self.stream.write(json.dumps(value, sort_keys=True))
        self.first = False

    def close(self) -> None:
        self.stream.write("\n}\n")
        self.stream.close()


def function_template_hash(ir: SemanticIR) -> str:
    reachable = ir.reachable()
    normalized = []
    input_names: dict[int, str] = {}
    next_input = 0
    for nid in sorted(reachable):
        node = ir.nodes[nid]
        args = []
        for arg in node.args:
            if arg in input_names:
                args.append(input_names[arg])
            else:
                args.append(arg)
        if node.op in {"INPUT", "MEM_INPUT", "UNKNOWN_FLAGS", "LOOP_CARRY"}:
            input_names[nid] = f"ARG{next_input}"
            next_input += 1
            normalized.append((node.op, node.width, input_names[nid], node.proof))
        else:
            normalized.append((node.op, node.width, tuple(args), node.proof, node.domain))
    return hashlib.sha256(repr(normalized).encode()).hexdigest()


def write_helpers(path: Path) -> None:
    path.write_text(
        """/* Pseudo helpers used by semantic_block_reducer_v9r2 output.
 * They document semantics; this file is not intended to compile. */
#define REPEAT_OBSERVED(n) for_observed_repeat(n)
#define IF_OBSERVED(x) observed_branch(x)
#define GOTO_OBSERVED(x) observed_goto(x)
#define CALL_OBSERVED(...) observed_call(__VA_ARGS__)
#define SEMANTIC_CALL(group, ...) observed_semantic_call(group, __VA_ARGS__)
#define UDIVREM_WIDTH_SPECIALIZED(num, div) semantic_udivrem(num, div)
#define STORE(addr, value) observed_store(addr, value)
#define DISPATCH_OBSERVED(selector) observed_dispatch(selector)
#define SWITCH_OBSERVED(selector) observed_switch(selector)
#define ENCODED_DIRECT_JUMP(target) encoded_direct_jump(target)
#define FRAME_OWNER(saved, locals) observed_frame_owner(saved, locals)
#define FRAME_BOUNDARY_ADDR(index) frame_boundary_addr(index)
#define FRAME_BOUNDARY_LOAD64(index) frame_boundary_load64(index)
#define FRAME_PARENT_LOAD64(index) frame_parent_load64(index) /* proof-gated only */
/* saved_entry_rflags denotes the RFLAGS value saved by an exact PUSHFQ state-frame prologue. */
/* Comparison helpers u_ge/u_lt/u_gt/u_le and s_ge/s_lt/s_gt/s_le describe
 * x86 CMP predicates. bit()/signbit64()/u32() are semantic pseudoperations. */
/* MacroIR names such as XNOR64/AFFINE64/PREDICATE_EXTRACT are semantic
 * pseudoperations backed by the macro catalog and proof tags.
 * UNKNOWN_FLAGS_* means the macro value was reduced but its exact flag
 * live-out was intentionally not fabricated. */
""",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def self_test() -> int:
    facts = FactDB()
    frame = V7Frame(1, 7, 0, 1, 0, 0x1000, 0, 99, 0x2000, "ret")
    rows = [
        {"idx": 0, "tid": 7, "rip": "0x1000", "mnem": "mov", "ins": "mov rax, rcx", "inputs": [{"kind": "reg", "name": "rcx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rcx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 1, "tid": 7, "rip": "0x1001", "mnem": "xor", "ins": "xor rax, rax", "inputs": [{"kind": "reg", "name": "rax", "width": 64}, {"kind": "reg", "name": "rax", "width": 64}], "written_regs": ["rax"], "read_regs": ["rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        # Regression: semantic_events may contain the destination MEM operand in
        # inputs.  Since it is not in loads, it must NOT enter the value DAG.
        {"idx": 2, "tid": 7, "rip": "0x1002", "mnem": "mov", "ins": "mov [rsp+0x20], rax", "pre_regs": {"rsp": "0x100000"}, "inputs": [{"kind": "mem", "ea": "0x100020", "size": 8, "width": 64}, {"kind": "reg", "name": "rax", "width": 64}], "written_regs": [], "read_regs": ["rax"], "loads": [], "stores": [{"ea": "0x100020", "size": 8}], "validation": {"registers_ok": True, "stores_ok": True}},
        {"idx": 3, "tid": 7, "rip": "0x1003", "mnem": "mov", "ins": "mov rdx, [rsp+0x20]", "pre_regs": {"rsp": "0x100000"}, "inputs": [{"kind": "mem", "ea": "0x100020", "size": 8, "width": 64}], "written_regs": ["rdx"], "read_regs": [], "loads": [{"ea": "0x100020", "size": 8}], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 4, "tid": 7, "rip": "0x1004", "mnem": "mov", "ins": "mov rax, rdx", "inputs": [{"kind": "reg", "name": "rdx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rdx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 5, "tid": 7, "rip": "0x1005", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir, diag, memssa = lower_rows(rows, frame, facts, [], [], allow_trace_fold=False)
    assert diag["loads_single_reaching_def"] >= 1, diag
    assert any(x.reason == "xor-self" for x in ir.cancellations), ir.cancellations
    store_def = next(d for d in ir.memory_defs if d.idx == 2)
    assert not any(ir.nodes[n].op == "MEM_INPUT" for n in ir.leaves(store_def.value_node)), "destination memory leaked into stored value"
    assert any(u.resolution == "SINGLE_DEF" and u.idx == 3 for u in memssa.uses), memssa.uses
    text = PseudoCPrinter(ir).render(frame, [], diag, 6, 6, 1)
    assert "return" in text and "copy(" not in text.lower(), text

    # The interleaved constant-complement form used by the dispatch blocks is
    # a dependency DAG, not a contiguous MOV/NOT XNOR idiom.
    xnor_ir = SemanticIR()
    x = xnor_ir.input(64, "x")
    k = xnor_ir.const(64, 0x016242EBA75ACC2C)
    nk = xnor_ir.const(64, (~0x016242EBA75ACC2C) & MASK64)
    nx = xnor_ir.make("NOT", 64, (x,))
    left = xnor_ir.make("OR", 64, (x, nk))
    right = xnor_ir.make("OR", 64, (nx, k))
    reduced_xnor = xnor_ir.make("NOT", 64, (xnor_ir.make("AND", 64, (left, right)),))
    assert xnor_ir.nodes[reduced_xnor].op == "MACRO_XNOR64", xnor_ir.nodes[reduced_xnor]
    assert xnor_ir.nodes[reduced_xnor].args == (x, k), xnor_ir.nodes[reduced_xnor]

    # Regression: a macro that writes EAX must zero-extend into RAX and must not
    # fabricate exact flags merely because its span contains IMUL.
    frame2 = V7Frame(2, 7, 0, 1, 0, 0x2000, 10, 20, 0x2002, "ret")
    macro = MacroSpec(
        group="modular_constant_materializer32", kind="MOD_CONST32",
        start_rip=0x2000, end_rip=0x2000, proof="TRACE_CORROBORATED",
        expression="eax = observed_mod32", input_regs=("rcx",), output_regs=("rax",),
        collapsible=True, details={"decoded_value": 0x1234, "dst_parent": "rax"},
    )
    rows2 = [
        {"idx": 10, "tid": 7, "rip": "0x2000", "mnem": "imul", "ins": "imul eax, ecx, 7", "inputs": [{"kind": "reg", "name": "ecx", "width": 32}, {"kind": "imm", "value": "0x7", "width": 32}], "written_regs": ["eax"], "read_regs": ["ecx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 11, "tid": 7, "rip": "0x2001", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir2, diag2, _ = lower_rows(rows2, frame2, facts, [macro], [], allow_trace_fold=False)
    ret2 = [n for n in ir2.nodes.values() if n.op == "RETURN"][-1]
    rax_node = ir2.nodes[ret2.args[0]]
    assert rax_node.op == "ZEXT32", rax_node
    assert any(n.op == "UNKNOWN_FLAGS" for n in ir2.nodes.values()), "macro flags were silently fabricated/preserved"

    # Regression: MODCONST_RSP STACK_LOAD must rejoin MemorySSA and resolve the
    # store written earlier, rather than remain an opaque MODCONST_RSP node.
    frame3 = V7Frame(3, 7, 0, 1, 0, 0x3000, 20, 30, 0x3003, "ret")
    modrsp = MacroSpec(
        group="modconst_rsp_derivation", kind="MODCONST_RSP",
        start_rip=0x3001, end_rip=0x3001, proof="TRACE_CORROBORATED",
        expression="rdx=*[rsp+0x40]", input_regs=("rsp", "rcx", "rax"), output_regs=("rdx",),
        collapsible=True, details={"final_offset": 0x40, "use_kind": "STACK_LOAD", "result_parent": "rdx", "pointer_semantics_proven": True},
    )
    rows3 = [
        {"idx": 20, "tid": 7, "rip": "0x3000", "mnem": "mov", "ins": "mov [rsp+0x40], rax", "pre_regs": {"rsp": "0x200000"}, "inputs": [{"kind": "mem", "ea": "0x200040", "size": 8, "width": 64}, {"kind": "reg", "name": "rax", "width": 64}], "written_regs": [], "read_regs": ["rax"], "loads": [], "stores": [{"ea": "0x200040", "size": 8}], "validation": {"registers_ok": True, "stores_ok": True}},
        {"idx": 21, "tid": 7, "rip": "0x3001", "mnem": "mov", "ins": "mov rdx, [rsp+0x40]", "pre_regs": {"rsp": "0x200000"}, "inputs": [{"kind": "mem", "ea": "0x200040", "size": 8, "width": 64}], "written_regs": ["rdx"], "read_regs": [], "loads": [{"ea": "0x200040", "size": 8}], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 22, "tid": 7, "rip": "0x3002", "mnem": "mov", "ins": "mov rax, rdx", "inputs": [{"kind": "reg", "name": "rdx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rdx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 23, "tid": 7, "rip": "0x3003", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir3, diag3, memssa3 = lower_rows(rows3, frame3, facts, [modrsp], [], allow_trace_fold=False)
    assert any(u.source == "macro:MODCONST_RSP" and u.resolution == "SINGLE_DEF" for u in memssa3.uses), memssa3.uses
    assert not any(n.op == "MACRO_MODCONST_RSP" for n in ir3.nodes.values()), "MODCONST_RSP did not rejoin MemorySSA"

    # V7 regression: syntax fallback must reconstruct a missing ADD source and
    # decision recovery must turn CMP+JE into a named predicate, never add().
    frame4 = V7Frame(4, 7, 0, 1, 0, 0x4000, 30, 34, 0x4004, "ret")
    rows4 = [
        {"idx": 30, "tid": 7, "rip": "0x4000", "mnem": "mov", "ins": "mov rax, rcx", "inputs": [{"kind": "reg", "name": "rcx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rcx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 31, "tid": 7, "rip": "0x4001", "mnem": "add", "ins": "add rax, 5", "inputs": [], "written_regs": ["rax"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 32, "tid": 7, "rip": "0x4002", "mnem": "cmp", "ins": "cmp rax, 5", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 33, "tid": 7, "rip": "0x4003", "mnem": "je", "ins": "je 0x4010", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 34, "tid": 7, "rip": "0x4004", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir4, diag4, _ = lower_rows(rows4, frame4, facts, [], [], allow_trace_fold=False)
    cp4 = CompactPseudoCPrinter(ir4)
    text4 = cp4.render(frame4, [], diag4, 5, 5, 1)
    dec4 = control_decision_records(ir4, cp4)
    assert "add()" not in text4.lower(), text4
    assert "copy(" not in text4.lower(), text4
    assert len(dec4) == 1 and "ZERO_TEST64" in dec4[0]["predicate"] and "in_rcx" in dec4[0]["predicate"], dec4
    assert "pred_4003" in text4, text4

    # V8 regression: TEST x,0 is a proved zero-result flag producer.  The
    # syntactic input remains auditable, but the effective dependency vanishes.
    frame5 = V7Frame(5, 7, 0, 1, 0, 0x5000, 40, 43, 0x5003, "ret")
    rows5 = [
        {"idx": 40, "tid": 7, "rip": "0x5000", "mnem": "mov", "ins": "mov rax, rcx", "inputs": [{"kind": "reg", "name": "rcx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rcx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 41, "tid": 7, "rip": "0x5001", "mnem": "test", "ins": "test rax, 0", "inputs": [{"kind": "reg", "name": "rax", "width": 64}, {"kind": "imm", "value": "0x0", "width": 64}], "written_regs": [], "read_regs": ["rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 42, "tid": 7, "rip": "0x5002", "mnem": "jne", "ins": "jne 0x5010", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 43, "tid": 7, "rip": "0x5003", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir5, diag5, _ = lower_rows(rows5, frame5, facts, [], [], allow_trace_fold=False)
    cp5 = CompactPseudoCPrinter(ir5)
    dec5 = control_decision_records(ir5, cp5)
    text5 = cp5.render(frame5, [], diag5, 4, 4, 1)
    assert len(dec5) == 1, dec5
    assert dec5[0]["constant_value"] is False and dec5[0]["decision_class"] == "CONSTANT_PROVEN", dec5
    assert dec5[0]["syntactic_inputs"] == ["rcx"] and dec5[0]["effective_inputs"] == [], dec5
    assert dec5[0]["contains_unknown"] is False, dec5
    assert "OPAQUE_CONST_FALSE" in text5 and "IF_OBSERVED(pred_5002)" not in text5, text5

    # V9 regression: TEST with fully symbolic operands still architecturally
    # clears CF/OF.  JAE therefore folds true without knowing either operand.
    frame6 = V7Frame(6, 7, 0, 1, 0, 0x6000, 50, 52, 0x6002, "ret")
    rows6 = [
        {"idx": 50, "tid": 7, "rip": "0x6000", "mnem": "test", "ins": "test rdx, rax", "inputs": [{"kind": "reg", "name": "rdx", "width": 64}, {"kind": "reg", "name": "rax", "width": 64}], "written_regs": [], "read_regs": ["rdx", "rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 51, "tid": 7, "rip": "0x6001", "mnem": "jae", "ins": "jae 0x6010", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 52, "tid": 7, "rip": "0x6002", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir6, diag6, _ = lower_rows(rows6, frame6, facts, [], [], allow_trace_fold=False)
    cp6 = CompactPseudoCPrinter(ir6)
    dec6 = control_decision_records(ir6, cp6)
    assert len(dec6) == 1 and dec6[0]["constant_value"] is True, dec6
    assert "CF=0" in (dec6[0]["constant_reason"] or "") and dec6[0]["effective_inputs"] == [], dec6

    # V9 regression: exact LEA arithmetic recovers an encoded direct JMP target
    # without borrowing the observed successor as proof.
    frame7 = V7Frame(7, 7, 0, 1, 0, 0x7000, 60, 63, 0x7003, "ret")
    rows7 = [
        {"idx": 60, "tid": 7, "rip": "0x7000", "mnem": "lea", "ins": "lea rax, [0x155BF56DB]", "inputs": [], "written_regs": ["rax"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 61, "tid": 7, "rip": "0x7001", "mnem": "lea", "ins": "lea rax, [rax-0x12EC480F]", "inputs": [{"kind": "reg", "name": "rax", "width": 64}], "written_regs": ["rax"], "read_regs": ["rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 62, "tid": 7, "rip": "0x7002", "mnem": "jmp", "ins": "jmp rax", "inputs": [{"kind": "reg", "name": "rax", "width": 64}], "written_regs": [], "read_regs": ["rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 63, "tid": 7, "rip": "0x7003", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir7, diag7, _ = lower_rows(rows7, frame7, facts, [], [], allow_trace_fold=False)
    cp7 = CompactPseudoCPrinter(ir7)
    disp7 = dispatch_records(ir7, cp7)
    assert len(disp7) == 1 and disp7[0]["dispatch_class"] == "ENCODED_DIRECT_UNVALIDATED", disp7
    assert disp7[0]["selector_constant"] == "0x142D30ECC" and disp7[0]["effective_inputs"] == [], disp7
    text7 = cp7.render(frame7, [], diag7, 4, 4, 1)
    assert "ENCODED_DIRECT_UNVALIDATED" in text7 and "DISPATCH_OBSERVED" not in text7, text7

    # V9 regression: 8 saved registers (0x40) + 0x598 locals yields a 0x5D8
    # frame boundary.  It is *not* promoted to semantic parent without provenance.
    frame8 = V7Frame(8, 7, 0, 1, 0, 0x8000, 70, 80, 0x800A, "ret")
    saved_regs = ["r15", "r14", "r13", "r12", "rsi", "rdi", "rbp", "rbx"]
    rows8 = []
    for off, reg in enumerate(saved_regs):
        rows8.append({"idx": 70 + off, "tid": 7, "rip": hex(0x8000 + off), "mnem": "push", "ins": f"push {reg}", "inputs": [{"kind": "reg", "name": reg, "width": 64}], "written_regs": [], "read_regs": [reg], "loads": [], "stores": [], "validation": {"registers_ok": True}})
    rows8 += [
        {"idx": 78, "tid": 7, "rip": "0x8008", "mnem": "sub", "ins": "sub rsp, 598", "inputs": [{"kind": "reg", "name": "rsp", "width": 64}, {"kind": "imm", "value": "0x598", "width": 64}], "written_regs": ["rsp"], "read_regs": ["rsp"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 79, "tid": 7, "rip": "0x8009", "mnem": "mov", "ins": "mov rax, qword ptr [rsp+r13+5D8]", "pre_regs": {"rsp": "0x100000"}, "inputs": [{"kind": "mem", "ea": "0x1005F8", "size": 8, "width": 64}], "written_regs": ["rax"], "read_regs": ["r13"], "loads": [{"ea": "0x1005F8", "size": 8}], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 80, "tid": 7, "rip": "0x800A", "mnem": "add", "ins": "add rsp, 598", "inputs": [{"kind": "reg", "name": "rsp", "width": 64}, {"kind": "imm", "value": "0x598", "width": 64}], "written_regs": ["rsp"], "read_regs": ["rsp"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 81, "tid": 7, "rip": "0x800B", "mnem": "pop", "ins": "pop rbx", "inputs": [], "written_regs": ["rbx"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 82, "tid": 7, "rip": "0x800C", "mnem": "pop", "ins": "pop rbp", "inputs": [], "written_regs": ["rbp"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 83, "tid": 7, "rip": "0x800D", "mnem": "pop", "ins": "pop rdi", "inputs": [], "written_regs": ["rdi"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 84, "tid": 7, "rip": "0x800E", "mnem": "pop", "ins": "pop rsi", "inputs": [], "written_regs": ["rsi"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 85, "tid": 7, "rip": "0x800F", "mnem": "pop", "ins": "pop r12", "inputs": [], "written_regs": ["r12"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 86, "tid": 7, "rip": "0x8010", "mnem": "pop", "ins": "pop r13", "inputs": [], "written_regs": ["r13"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 87, "tid": 7, "rip": "0x8011", "mnem": "pop", "ins": "pop r14", "inputs": [], "written_regs": ["r14"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 88, "tid": 7, "rip": "0x8012", "mnem": "pop", "ins": "pop r15", "inputs": [], "written_regs": ["r15"], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 89, "tid": 7, "rip": "0x8013", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir8, diag8, _ = lower_rows(rows8, frame8, facts, [], [], allow_trace_fold=False)
    assert ir8.stack_frame_regions and ir8.stack_frame_regions[0]["boundary_delta"] == 0x5D8, ir8.stack_frame_regions
    assert ir8.stack_frame_regions[0]["close_confidence"] == "EPILOGUE_MATCHED_EXACT", ir8.stack_frame_regions
    assert diag8["frame_boundary_accesses"] == 1 and diag8["parent_stack_accesses"] == 0, diag8
    boundary_nodes = [(nid, n) for nid, n in ir8.nodes.items() if n.op == "FRAME_BOUNDARY_LOAD"]
    assert boundary_nodes, [(nid, n.op, n.text) for nid, n in ir8.nodes.items()]
    expr8 = CompactPseudoCPrinter(ir8).expr(boundary_nodes[-1][0], 8)
    assert "frame_boundary_load64" in expr8, expr8

    # V9 regression: PUSHFQ + LEA stack allocation is a state-frame owner.
    # parent_delta=0x220, so +0x218 is the saved entry RFLAGS slot.
    frame9 = V7Frame(9, 7, 0, 1, 0, 0x9000, 90, 93, 0x9003, "ret")
    rows9 = [
        {"idx": 90, "tid": 7, "rip": "0x9000", "mnem": "pushfq", "ins": "pushfq", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 91, "tid": 7, "rip": "0x9001", "mnem": "lea", "ins": "lea rsp, qword ptr ss:[rsp-218]", "inputs": [{"kind": "reg", "name": "rsp", "width": 64}], "written_regs": ["rsp"], "read_regs": ["rsp"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 92, "tid": 7, "rip": "0x9002", "mnem": "mov", "ins": "mov rax, qword ptr ss:[rsp+218]", "pre_regs": {"rsp": "0x200000"}, "inputs": [{"kind": "mem", "ea": "0x200218", "size": 8, "width": 64}], "written_regs": ["rax"], "read_regs": [], "loads": [{"ea": "0x200218", "size": 8}], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 93, "tid": 7, "rip": "0x9003", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir9, diag9, _ = lower_rows(rows9, frame9, facts, [], [], allow_trace_fold=False)
    assert ir9.stack_frame_regions and ir9.stack_frame_regions[0]["kind"] == "STATE_FRAME", ir9.stack_frame_regions
    assert ir9.stack_frame_regions[0]["boundary_delta"] == 0x220, ir9.stack_frame_regions
    ret9 = [n for n in ir9.nodes.values() if n.op == "RETURN"][-1]
    expr9 = CompactPseudoCPrinter(ir9).expr(ret9.args[0], 8)
    assert expr9 == "saved_entry_rflags", expr9

    # V9 frame-recovery regression: repeated A/B stack phases recover the
    # 0x6E8/0x510 boundaries and aggregate to 63/62 observed occurrences.
    sig_regions = [
        {"kind": "CALLEE_FRAME", "saved": saved_regs, "saved_bytes": 0x40, "local_size": 0x6A8, "boundary_delta": 0x6E8, "start_idx": 100, "start_rip": 0xA000},
        {"kind": "CALLEE_FRAME", "saved": saved_regs, "saved_bytes": 0x40, "local_size": 0x4D0, "boundary_delta": 0x510, "start_idx": 200, "start_rip": 0xB000},
        {"kind": "CALLEE_FRAME", "saved": saved_regs, "saved_bytes": 0x40, "local_size": 0x6A8, "boundary_delta": 0x6E8, "start_idx": 1000, "start_rip": 0xA000},
    ]
    sig_loop = RepeatRegion(7, 8, 62, ((90, 300),), 90, 300, 301, 8684, 538408, "selftest", 2)
    annotate_stack_frame_regions_with_repeats(sig_regions, [sig_loop])
    sigs = {x["signature_id"]: x for x in summarize_stack_frame_signatures(sig_regions)}
    assert sig_regions[0]["signature_id"] == sig_regions[2]["signature_id"], sig_regions
    assert sig_regions[0]["signature_id"] != sig_regions[1]["signature_id"], sig_regions
    assert sigs["STACK_PHASE_A"]["boundary_delta"] == 0x6E8 and sigs["STACK_PHASE_A"]["observed_occurrences"] == 63, sigs
    assert sigs["STACK_PHASE_B"]["boundary_delta"] == 0x510 and sigs["STACK_PHASE_B"]["observed_occurrences"] == 62, sigs

    # V9R regression: a macro-created UNKNOWN_FLAGS at IMUL must be replaced by
    # the later SHR producer. MOV/NOT preserve the SHR flags through to JE.
    frame10 = V7Frame(10, 7, 0, 1, 0, 0xA000, 100, 105, 0xA005, "ret")
    mod10 = MacroSpec(
        group="modular_constant_materializer32", kind="MOD_CONST32",
        start_rip=0xA000, end_rip=0xA000, proof="TRACE_CORROBORATED",
        expression="r14d = observed_mod32", input_regs=("rdi",), output_regs=("r14",),
        collapsible=True, details={"dst_parent": "r14"},
    )
    rows10 = [
        {"idx": 100, "tid": 7, "rip": "0xA000", "mnem": "imul", "ins": "imul r14d, edi, 0xB726DD0", "inputs": [{"kind": "reg", "name": "edi", "width": 32}, {"kind": "imm", "value": "0xB726DD0", "width": 32}], "written_regs": ["r14d"], "read_regs": ["edi"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 101, "tid": 7, "rip": "0xA001", "mnem": "shr", "ins": "shr rdx, 20", "inputs": [{"kind": "reg", "name": "rdx", "width": 64}, {"kind": "imm", "value": "0x20", "width": 8}], "written_regs": ["rdx"], "read_regs": ["rdx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 102, "tid": 7, "rip": "0xA002", "mnem": "mov", "ins": "mov rax, rbx", "inputs": [{"kind": "reg", "name": "rbx", "width": 64}], "written_regs": ["rax"], "read_regs": ["rbx"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 103, "tid": 7, "rip": "0xA003", "mnem": "not", "ins": "not rax", "inputs": [{"kind": "reg", "name": "rax", "width": 64}], "written_regs": ["rax"], "read_regs": ["rax"], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 104, "tid": 7, "rip": "0xA004", "mnem": "je", "ins": "je 0xA010", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 105, "tid": 7, "rip": "0xA005", "mnem": "ret", "ins": "ret", "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [], "validation": {"registers_ok": True}},
    ]
    ir10, diag10, _ = lower_rows(rows10, frame10, facts, [mod10], [], allow_trace_fold=False)
    cp10 = CompactPseudoCPrinter(ir10)
    dec10 = control_decision_records(ir10, cp10)
    assert len(dec10) == 1, dec10
    assert dec10[0]["flag_source_rip"] == "0xA001" and dec10[0]["flag_source_mnemonic"] == "shr", dec10
    assert dec10[0]["predicate_recovered"] is True and dec10[0]["contains_unknown"] is False, dec10
    assert "HIGH32_ZERO_GUARD" in dec10[0]["predicate"], dec10

    # V9R2 regression: three physical CALL targets with identical normalized
    # arguments/context are a cross-target signature candidate, not silently
    # rewritten as one semantic callee until target equivalence is proven.
    ir11 = SemanticIR()
    a11 = ir11.input(64, "state_a")
    f11 = ir11.add("ADDR_FRAME", 64, memory_identity=MemoryIdentity("FRAME_LOCAL", 11, 0x7C0), proof="ALGEBRAIC_PROVEN")
    sel11 = ir11.make("ADD", 64, (a11, ir11.const(64, 0x10)))
    j11 = ir11.add("JUMP", 64, args=(sel11,), text="jmp rax", origin_rips=(0xB000,), origin_indices=((7, 200),), region="loop_x")
    ir11.roots.add(j11)
    call_nodes11 = []
    for off, target in enumerate((0xB101, 0xB202, 0xB303), start=1):
        c = ir11.add("CALL", 64, args=(a11, f11), text=f"call 0x{target:X}", origin_rips=(0xB000 + off,), origin_indices=((7, 200 + off),), region="loop_x", proof="TRACE_CORROBORATED")
        ir11.roots.add(c)
        call_nodes11.append(c)
    groups11, map11 = semantic_call_groups(ir11, {})
    candidates11 = [g for g in groups11 if g.get("group_class") == "CROSS_TARGET_SIGNATURE_CANDIDATE"]
    assert len(candidates11) == 1 and candidates11[0]["occurrence_count"] == 3 and candidates11[0]["physical_target_count"] == 3, candidates11
    assert map11 == {}, map11

    # V9R2 regression: a manually corroborated DIV-width specialization can be
    # semantically elided without pretending its predicate is constant.
    width_map12 = {0xA004: {
        "jcc_rip": 0xA004, "semantic_equivalence": "PROVEN",
        "guard_expression": "high32(numerator|divisor) == 0",
        "numerator": "RAX", "divisor": "R10",
    }}
    cp12 = CompactPseudoCPrinter(ir10, width_specializations=width_map12)
    dec12 = control_decision_records(ir10, cp12)[0]
    assert dec12["decision_class"] == "WIDTH_SPECIALIZATION_PROVEN", dec12
    st12 = cp12.statement_for(next(n for n in ir10.roots if ir10.nodes[n].op == "JCC")) or ""
    assert "UDIVREM_WIDTH_SPECIALIZED" in st12 and "IF_OBSERVED" not in st12, st12

    # V12 regression: RIP-relative LEA uses architectural/trace-corroborated
    # next RIP as a constant, never a shared PC_BASE input.  With raw bytes the
    # entire chain must fold to the exact selector 0x142D0FADF.
    frame12 = V7Frame(12, 7, 0, 1, 0, 0x142D07ACD, 300, 303, 0x142D07ADD, "ret")
    rows12 = [
        {"idx": 300, "tid": 7, "rip": "0x142D07ACD", "mnem": "lea",
         "ins": "lea rax, [rip + 0x1d54fd51]", "raw": "48 8d 05 51 fd 54 1d",
         "inputs": [], "written_regs": ["rax"], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 301, "tid": 7, "rip": "0x142D07AD4", "mnem": "lea",
         "ins": "lea rax, [rax - 0x1d547d46]", "inputs": [{"kind": "reg", "name": "rax", "width": 64}],
         "written_regs": ["rax"], "read_regs": ["rax"], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 302, "tid": 7, "rip": "0x142D07ADB", "mnem": "jmp", "ins": "jmp rax",
         "inputs": [{"kind": "reg", "name": "rax", "width": 64}], "written_regs": [], "read_regs": ["rax"],
         "loads": [], "stores": [], "validation": {"registers_ok": True}},
        {"idx": 303, "tid": 7, "rip": "0x142D07ADD", "mnem": "ret", "ins": "ret",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
    ]
    ir12, diag12, _ = lower_rows(rows12, frame12, facts, [], [], allow_trace_fold=False)
    assert not any(n.op == "INPUT" and n.text == "PC_BASE" for n in ir12.nodes.values()), "RIP-relative LEA created PC_BASE input"
    jmp12 = next(n for n in ir12.nodes.values() if n.op == "JUMP")
    assert _const_node_value(ir12, jmp12.args[0]) == 0x142D0FADF, (jmp12, ir12.nodes[jmp12.args[0]])
    assert not ir12.recovery_metadata.get("zero_arity_gaps"), ir12.recovery_metadata.get("zero_arity_gaps")

    # V14 P0 regression: MACRO_MOD_CONST32 is transparent in the count domain,
    # but only an explicitly proven macro relation permits the ROL rewrite.
    rot_ir = SemanticIR()
    rot_x = rot_ir.input(64, "rot_x")
    rot_s = rot_ir.input(64, "rot_s")
    rot_l = rot_ir.add("MACRO_MOD_CONST32", 32, args=(rot_s,), proof="TRACE_CORROBORATED", metadata={"details": {"encoded_imm": 0xFFFFFF85, "relation_proof": "ALGEBRAIC_PROVEN"}})
    rot_r = rot_ir.add("MACRO_MOD_CONST32", 32, args=(rot_s,), proof="TRACE_CORROBORATED", metadata={"details": {"encoded_imm": 0x3B, "relation_proof": "ALGEBRAIC_PROVEN"}})
    rot_root = rot_ir.make("OR", 64, (rot_ir.make("SHL", 64, (rot_x, rot_l)), rot_ir.make("LSHR", 64, (rot_x, rot_r))))
    rot_ir.roots.add(rot_root)
    rot_meta = semantic_recovery_pipeline(rot_ir, level="canonical")
    assert rot_ir.nodes[rot_root].op == "ROL", rot_ir.nodes[rot_root]
    assert rot_ir.nodes[rot_root].metadata["left_count_nf"]["coefficient"] == 5, rot_ir.nodes[rot_root].metadata
    assert rot_ir.nodes[rot_root].metadata["right_count_nf"]["coefficient"] == 59, rot_ir.nodes[rot_root].metadata
    assert int(rot_meta.get("shift_count_nf_stats", {}).get("dynamic_rotate_rewrites", 0)) >= 1, rot_meta.get("shift_count_nf_stats")

    blocked = SemanticIR()
    bx, bs = blocked.input(64, "x"), blocked.input(64, "s")
    bl = blocked.add("MACRO_MOD_CONST32", 32, args=(bs,), proof="TRACE_CORROBORATED", metadata={"details": {"encoded_imm": 0xFFFFFF85}})
    br = blocked.add("MACRO_MOD_CONST32", 32, args=(bs,), proof="TRACE_CORROBORATED", metadata={"details": {"encoded_imm": 0x3B}})
    broot = blocked.make("OR", 64, (blocked.make("SHL", 64, (bx, bl)), blocked.make("LSHR", 64, (bx, br))))
    blocked.roots.add(broot)
    blocked_meta = semantic_recovery_pipeline(blocked, level="canonical")
    assert blocked.nodes[broot].op == "OR", blocked.nodes[broot]
    assert any(x.get("final_reason") == "ROTATE_BLOCKED_BY_COUNT_MACRO_PROOF" for x in blocked_meta.get("rotate_diagnostics", [])), blocked_meta

    missing = SemanticIR()
    mx, ms = missing.input(64, "x"), missing.input(64, "s")
    ml = missing.add("MACRO_MOD_CONST32", 32, args=(ms,), proof="TRACE_CORROBORATED", metadata={"details": {}})
    mr = missing.add("MACRO_MOD_CONST32", 32, args=(ms,), proof="TRACE_CORROBORATED", metadata={"details": {"encoded_imm": 0x3B}})
    mroot = missing.make("OR", 64, (missing.make("SHL", 64, (mx, ml)), missing.make("LSHR", 64, (mx, mr))))
    missing.roots.add(mroot)
    missing_meta = semantic_recovery_pipeline(missing, level="canonical")
    assert missing.nodes[mroot].op == "OR"
    assert any(x.get("left_count", {}).get("reason") == "MOD_CONST32_MISSING_ENCODED_IMMEDIATE" for x in missing_meta.get("rotate_diagnostics", [])), missing_meta

    # V12 regression: bitvector XOR is width-generic and must not depend on a
    # boolean-domain truth table.
    bool_ir = SemanticIR()
    bool_a = bool_ir.input(64, "bool_a")
    bool_b = bool_ir.input(64, "bool_b")
    # Build this regression with add() so it still exercises the recovery-pass
    # matcher; V18.1 make() now canonicalizes the same shape eagerly.
    bool_or = bool_ir.add("OR", 64, (bool_a, bool_b))
    bool_and = bool_ir.add("AND", 64, (bool_a, bool_b))
    bool_not_and = bool_ir.add("NOT", 64, (bool_and,))
    bool_root = bool_ir.add("AND", 64, (bool_or, bool_not_and))
    bool_ir.roots.add(bool_root)
    bool_meta = semantic_recovery_pipeline(bool_ir, level="canonical")
    assert bool_ir.nodes[bool_root].op == "XOR" and set(bool_ir.nodes[bool_root].args) == {bool_a, bool_b}, bool_ir.nodes[bool_root]
    assert int(bool_meta.get("bitvector_boolean_stats", {}).get("rewrites", 0)) >= 1, bool_meta.get("bitvector_boolean_stats")

    # V14 regression mirroring the real frame-3 producer/consumer chain:
    # CMP GS:[18],0 -> PUSHFQ/.../POPFQ -> JS consumes SF, so the semantic
    # predicate is the sign bit, not a zero-test.  A separate JE case below
    # verifies that ZF still projects to GS_FIELD_ZERO_TEST64.
    frame13 = V7Frame(13, 7, 0, 1, 0, 0x142D469F4, 400, 405, 0x142D46A02, "ret")
    rows13 = [
        {"idx": 400, "tid": 7, "rip": "0x142D469F4", "mnem": "cmp", "ins": "cmp qword ptr gs:[0x18], 0",
         "inputs": [{"kind": "mem", "ea": "0x18", "size": 8, "width": 64, "old": "UNKNOWN"}],
         "written_regs": ["rflags"], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True, "flags_ok": True}},
        {"idx": 401, "tid": 7, "rip": "0x142D469FC", "mnem": "pushfq", "ins": "pushfq",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 402, "tid": 7, "rip": "0x142D469FD", "mnem": "nop", "ins": "nop",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 403, "tid": 7, "rip": "0x142D469FE", "mnem": "popfq", "ins": "popfq",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 404, "tid": 7, "rip": "0x142D469FF", "mnem": "js", "ins": "js 0x142D47010",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True, "flags_ok": True}},
        {"idx": 405, "tid": 7, "rip": "0x142D46A02", "mnem": "ret", "ins": "ret",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
    ]
    ir13, diag13, _ = lower_rows(rows13, frame13, facts, [], [], allow_trace_fold=False)
    gs_nodes13 = [n for n in ir13.nodes.values() if n.op == "GS_LOAD64"]
    gs_sign13 = [n for n in ir13.nodes.values() if n.op == "GS_FIELD_SIGN_TEST64"]
    gs_zero13 = [n for n in ir13.nodes.values() if n.op == "GS_FIELD_ZERO_TEST64"]
    assert gs_nodes13 and gs_sign13 and not gs_zero13, [(n.id, n.op, n.args, n.metadata) for n in ir13.nodes.values()]
    assert any(n.memory_identity and n.memory_identity.kind == "GS_RELATIVE" for n in ir13.nodes.values()), "GS memory identity collapsed to linear EA"
    assert diag13.get("gs_syntax_operands", 0) >= 1, diag13
    assert ir13.recovery_metadata.get("flag_projection_summary", {}).get("gs_sign_tests", 0) >= 1

    frame13z = V7Frame(14, 7, 0, 1, 0, 0x142D469F4, 410, 412, 0x142D46A02, "ret")
    rows13z = [
        {"idx": 410, "tid": 7, "rip": "0x142D469F4", "mnem": "cmp", "ins": "cmp qword ptr gs:[0x18], 0",
         "inputs": [{"kind": "mem", "ea": "0x18", "size": 8, "width": 64, "old": "UNKNOWN"}],
         "written_regs": ["rflags"], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True, "flags_ok": True}},
        {"idx": 411, "tid": 7, "rip": "0x142D469FC", "mnem": "je", "ins": "je 0x142D47010",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True, "flags_ok": True}},
        {"idx": 412, "tid": 7, "rip": "0x142D46A02", "mnem": "ret", "ins": "ret",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
    ]
    ir13z, _, _ = lower_rows(rows13z, frame13z, facts, [], [], allow_trace_fold=False)
    assert any(n.op == "GS_FIELD_ZERO_TEST64" for n in ir13z.nodes.values())
    assert not any(n.op == "GS_FIELD_SIGN_TEST64" for n in ir13z.nodes.values())

    # V14 regression: duplicate semantic addressing wrappers around the exact
    # same underlying value are transparent to rotate matching, but distinct
    # underlying values are not conflated.
    wrap_ir = SemanticIR()
    wx = wrap_ir.input(64, "mem_value")
    ws = wrap_ir.input(64, "count_state")
    w1 = wrap_ir.add("BASE_OFFSET_LOAD64", 64, args=(wx,), metadata={"base_reg": "r8", "field_offset": 0x10})
    w2 = wrap_ir.add("BASE_OFFSET_LOAD64", 64, args=(wx,), metadata={"base_reg": "r8", "field_offset": 0x10})
    wl = wrap_ir.add("TRUNC32", 32, args=(wrap_ir.make("MUL", 64, (ws, wrap_ir.const(64, 0xFFFFFF85))),))
    wr = wrap_ir.add("TRUNC32", 32, args=(wrap_ir.make("MUL", 64, (ws, wrap_ir.const(64, 0x3B))),))
    wroot = wrap_ir.make("OR", 64, (wrap_ir.make("SHL", 64, (w1, wl)), wrap_ir.make("LSHR", 64, (w2, wr))))
    wrap_ir.roots.add(wroot)
    wrap_meta = semantic_recovery_pipeline(wrap_ir, level="canonical")
    assert wrap_ir.nodes[wroot].op == "ROL", (wrap_ir.nodes[wroot], wrap_meta.get("rotate_diagnostics"))

    # V14 regression: stack-relative syntax must remain FRAME_LOCAL/MemorySSA,
    # not be wrapped in BASE_OFFSET_LOAD.
    stack_frame = V7Frame(15, 7, 0, 1, 0, 0xD000, 500, 501, 0xD001, "ret")
    stack_rows = [
        {"idx": 500, "tid": 7, "rip": "0xD000", "mnem": "mov", "ins": "mov rax, qword ptr [rsp+0x20]",
         "pre_regs": {"rsp": "0x200000"},
         "inputs": [{"kind": "mem", "ea": "0x200020", "size": 8, "width": 64}],
         "written_regs": ["rax"], "read_regs": [], "loads": [{"ea": "0x200020", "size": 8}], "stores": [],
         "validation": {"registers_ok": True}},
        {"idx": 501, "tid": 7, "rip": "0xD001", "mnem": "ret", "ins": "ret",
         "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": [],
         "validation": {"registers_ok": True}},
    ]
    stack_ir, stack_diag, _ = lower_rows(stack_rows, stack_frame, facts, [], [], allow_trace_fold=False)
    assert not any(n.op.startswith("BASE_OFFSET_LOAD") for n in stack_ir.nodes.values()), [
        (n.id, n.op, n.metadata) for n in stack_ir.nodes.values() if n.op.startswith("BASE_OFFSET_LOAD")
    ]

    # V14 regression: low8 dependence is provable through complement/high-ones,
    # and aligned shifted views participate in serial packed-state candidates.
    byte_ir = SemanticIR()
    bs = byte_ir.input(64, "packed_state")
    state0 = byte_ir.input(64, "state0")
    shifts = []
    for sh in (56, 48, 40, 32):
        sv = byte_ir.make("LSHR", 64, (bs, byte_ir.const(64, sh)))
        shifts.append(sv)
        byte_ir.make("OR", 64, (
            byte_ir.make("NOT", 64, (sv,)),
            byte_ir.const(64, 0xFFFFFFFFFFFFFF00),
        ))
    j1 = byte_ir.make("ADD", 64, (state0, shifts[0]))
    j2 = byte_ir.make("ADD", 64, (j1, shifts[1]))
    j3 = byte_ir.make("ADD", 64, (j2, shifts[2]))
    j4 = byte_ir.make("ADD", 64, (j3, shifts[3]))
    byte_ir.roots.add(j4)
    byte_meta = semantic_recovery_pipeline(byte_ir, level="canonical")
    assert len(byte_meta.get("proven_byte_views", [])) >= 4, byte_meta.get("low8_dependency_views")
    assert byte_meta.get("serial_byte_state_chain_candidates"), byte_meta.get("byte_fold_candidate_views")

    # Performance/safety regression: an arbitrary 4-push sequence is not a frame owner.
    fake_rows = []
    for i, reg in enumerate(("rax", "rcx", "rdx", "r8")):
        fake_rows.append({"idx": i, "rip": hex(0xC000+i), "mnem": "push", "ins": f"push {reg}"})
    fake_rows.append({"idx": 4, "rip": "0xC004", "mnem": "sub", "ins": "sub rsp, 0x500"})
    assert detect_stack_frame_regions(fake_rows) == [], detect_stack_frame_regions(fake_rows)

    # Regression: associative construction remains a binary tree and the
    # printer exposes both operands at every level.
    tree_ir = SemanticIR()
    ta, tb, tc = (tree_ir.input(64, x) for x in ("tree_a", "tree_b", "tree_c"))
    nested = tree_ir.make("OR", 64, (tree_ir.make("OR", 64, (ta, tb)), tc))
    tree_ir.roots.add(nested)
    assert not tree_ir.graph_invariant_failures(), tree_ir.graph_invariant_failures()
    tree_text = CompactPseudoCPrinter(tree_ir).expr(nested, 8)
    assert "tree_a" in tree_text and "tree_b" in tree_text and "tree_c" in tree_text, tree_text
    nary = tree_ir.make("OR", 64, (ta, tb, tc))
    assert len(tree_ir.nodes[nary].args) == 2 and tc in tree_ir.nodes[nary].args, tree_ir.nodes[nary]
    assert diag.get("graph_invariant_failures", 0) == 0
    # V15 semantic-key regressions: coefficients and external snapshots are
    # semantic payload, while trace provenance is not.
    key_ir = SemanticIR()
    key_x = key_ir.input(64, "key_x")
    two_x = key_ir.make("MUL", 64, (key_x, key_ir.const(64, 2)))
    three_x = key_ir.make("MUL", 64, (key_x, key_ir.const(64, 3)))
    assert key_ir.semantic_key(two_x) != key_ir.semantic_key(three_x)
    affine2 = key_ir.add("AFFINE", 64, args=(key_x,), metadata={
        "terms": [{"node": key_x, "coefficient": 2}], "bias": 0, "trunc_barrier": False})
    affine3 = key_ir.add("AFFINE", 64, args=(key_x,), metadata={
        "terms": [{"node": key_x, "coefficient": 3}], "bias": 0, "trunc_barrier": False})
    assert key_ir.semantic_key(affine2) != key_ir.semantic_key(affine3)
    mod5 = key_ir.add("MACRO_MOD_CONST32", 32, args=(key_x,), metadata={
        "group": "modular_constant_materializer32", "details": {"encoded_imm": 5}})
    mod59 = key_ir.add("MACRO_MOD_CONST32", 32, args=(key_x,), metadata={
        "group": "modular_constant_materializer32", "details": {"encoded_imm": 59}})
    assert key_ir.semantic_key(mod5) != key_ir.semantic_key(mod59)
    same_a = key_ir.add("ADD", 64, args=(key_x, key_ir.const(64, 7)), origin_rips=(0x1000,))
    same_b = key_ir.add("ADD", 64, args=(key_x, key_ir.const(64, 7)), origin_rips=(0x2000,))
    assert key_ir.semantic_key(same_a) == key_ir.semantic_key(same_b)
    read_a = key_ir.add("MEM_INPUT", 64, memory_identity=MemoryIdentity("EXTERNAL", address=0x1000, version=1), metadata={"snapshot_id": "read-a"})
    read_b = key_ir.add("MEM_INPUT", 64, memory_identity=MemoryIdentity("EXTERNAL", address=0x1000, version=2), metadata={"snapshot_id": "read-b"})
    flags_a = key_ir.add("UNKNOWN_FLAGS", 1, metadata={"snapshot_id": "flags-a"})
    flags_b = key_ir.add("UNKNOWN_FLAGS", 1, metadata={"snapshot_id": "flags-b"})
    assert key_ir.semantic_key(read_a) != key_ir.semantic_key(read_b)
    assert key_ir.semantic_key(flags_a) != key_ir.semantic_key(flags_b)

    # V17 regression: control/effect occurrences must never be value-interned.
    ctl_ir = SemanticIR()
    ctl_cond = ctl_ir.input(1, "same_predicate")
    jcc_a = ctl_ir.make("JCC", 1, (ctl_cond,), text="je 0x1000", origin_rips=(0x2000,), origin_indices=((7, 10),))
    jcc_b = ctl_ir.make("JCC", 1, (ctl_cond,), text="jne 0x3000", origin_rips=(0x2001,), origin_indices=((7, 11),))
    jump_a = ctl_ir.make("JUMP", 64, (key_x,), text="jmp rax", origin_rips=(0x2100,), origin_indices=((7, 12),))
    jump_b = ctl_ir.make("JUMP", 64, (key_x,), text="jmp rax", origin_rips=(0x2101,), origin_indices=((7, 13),))
    assert jcc_a != jcc_b and ctl_ir.semantic_key(jcc_a) != ctl_ir.semantic_key(jcc_b)
    assert jump_a != jump_b and ctl_ir.semantic_key(jump_a) != ctl_ir.semantic_key(jump_b)

    # V17 regression: exact complementary-multiplier dispatch identity.
    bo_ir = SemanticIR()
    bo_x = bo_ir.input(64, "logical_dispatch_base", observed_value=0x142C8A000, proof="TRACE_ONLY")
    bo_b = 0xFFFFFFFFFFF5E9C8
    bo_a = (bo_b + 1) & MASK64
    bo_root = bo_ir.make("ADD", 64, (
        bo_ir.make("MUL", 64, (bo_x, bo_ir.const(64, bo_a))),
        bo_ir.make("MUL", 64, (bo_ir.make("NOT", 64, (bo_x,)), bo_ir.const(64, bo_b))),
    ))
    bo_ir.roots.add(bo_root)
    bo_meta = semantic_recovery_pipeline(bo_ir, level="canonical")
    bo_node = bo_ir.nodes[bo_root]
    assert bo_node.op == "AFFINE" and bo_node.metadata.get("canonical") == "ENCODED_BASE_PLUS_OFFSET", bo_node
    assert int(bo_node.metadata.get("bias", -1)) == 0xA1638, bo_node.metadata
    assert bo_meta.get("dispatch_base_offset_nodes"), bo_meta

    # V18 regression: exact bit-vector boolean identities from frame-3 MBA.
    alg_ir = SemanticIR()
    alg_a = alg_ir.input(64, "alg_a")
    alg_b = alg_ir.input(64, "alg_b")
    # Build through add() to keep exercising the recovery matcher after V18.1
    # moved the same local identity into make().
    alg_and = alg_ir.add("AND", 64, (alg_a, alg_b))
    alg_not_and = alg_ir.add("NOT", 64, (alg_and,))
    alg_or = alg_ir.add("OR", 64, (alg_a, alg_b))
    alg_xor_form = alg_ir.add("AND", 64, (alg_not_and, alg_or))
    alg_xnor_root = alg_ir.add("NOT", 64, (alg_xor_form,))
    alg_ir.roots.add(alg_xnor_root)
    alg_meta = semantic_recovery_pipeline(alg_ir, level="canonical")
    assert alg_ir.nodes[alg_xnor_root].op == "XNOR", alg_ir.nodes[alg_xnor_root]
    assert alg_meta.get("bitvector_boolean_stats", {}).get("rewrites", 0) >= 1

    # ~(~A&~B) & ~(A&B) == XOR(A,B).
    eq_ir = SemanticIR()
    eq_a = eq_ir.input(64, "eq_a")
    eq_b = eq_ir.input(64, "eq_b")
    eq00 = eq_ir.make("AND", 64, (eq_ir.make("NOT", 64, (eq_a,)), eq_ir.make("NOT", 64, (eq_b,))))
    eq11 = eq_ir.make("AND", 64, (eq_a, eq_b))
    eq_root = eq_ir.make("AND", 64, (eq_ir.make("NOT", 64, (eq00,)), eq_ir.make("NOT", 64, (eq11,))))
    eq_ir.roots.add(eq_root)
    semantic_recovery_pipeline(eq_ir, level="canonical")
    assert eq_ir.nodes[eq_root].op == "XOR", eq_ir.nodes[eq_root]

    # ~(A&~B) & ~(~A&B) == XNOR(A,B).
    ne_ir = SemanticIR()
    ne_a = ne_ir.input(64, "ne_a")
    ne_b = ne_ir.input(64, "ne_b")
    ne01 = ne_ir.make("AND", 64, (ne_a, ne_ir.make("NOT", 64, (ne_b,))))
    ne10 = ne_ir.make("AND", 64, (ne_ir.make("NOT", 64, (ne_a,)), ne_b))
    ne_root = ne_ir.make("AND", 64, (ne_ir.make("NOT", 64, (ne01,)), ne_ir.make("NOT", 64, (ne10,))))
    ne_ir.roots.add(ne_root)
    semantic_recovery_pipeline(ne_ir, level="canonical")
    assert ne_ir.nodes[ne_root].op == "XNOR", ne_ir.nodes[ne_root]

    # Exact complementary-arm BITSELECTs collapse further to XOR/XNOR.
    mux_ir = SemanticIR()
    mux_s = mux_ir.input(64, "mux_s")
    mux_x = mux_ir.input(64, "mux_x")
    mux_root = mux_ir.make("BITSELECT", 64, (mux_s, mux_ir.make("NOT", 64, (mux_x,)), mux_x))
    mux_ir.roots.add(mux_root)
    semantic_recovery_pipeline(mux_ir, level="canonical")
    assert mux_ir.nodes[mux_root].op == "XOR", mux_ir.nodes[mux_root]

    # Conservative FNV-prime factoring: only exact small signed integer
    # multiples are grouped; the report must explicitly deny hash semantics.
    fnv_ir = SemanticIR()
    fnv_x = fnv_ir.input(64, "fnv_x")
    fnv_y = fnv_ir.input(64, "fnv_y")
    fnv_root = fnv_ir.make("ADD", 64, (
        fnv_ir.make("MUL", 64, (fnv_ir.const(64, (-FNV64_PRIME) & MASK64), fnv_x)),
        fnv_ir.make("MUL", 64, (fnv_ir.const(64, 3 * FNV64_PRIME), fnv_y)),
    ))
    fnv_ir.roots.add(fnv_root)
    fnv_meta = semantic_recovery_pipeline(fnv_ir, level="canonical")
    fnv_payload = fnv_ir.nodes[fnv_root].metadata.get("fnv_prime_factorization")
    assert fnv_payload and fnv_payload.get("all_terms_factored"), fnv_payload
    fnv_text = CompactPseudoCPrinter(fnv_ir).expr(fnv_root, 10)
    assert "FNV64_PRIME_LINEAR" in fnv_text and "-" in fnv_text and "3 *" in fnv_text, fnv_text
    assert fnv_meta["fnv_diagnostics"]["hash_semantics_proven"] is False

    # Aggressive diagnostics may group the same physical address shape, but
    # distinct MemorySSA versions remain explicitly blocked and are never CSE'd.
    fnv_mem_ir = SemanticIR()
    mem_a = fnv_mem_ir.add("MEM_INPUT", 64,
        memory_identity=MemoryIdentity("EXTERNAL", address=0x1000, version=1, writer_idx=10))
    mem_b = fnv_mem_ir.add("MEM_INPUT", 64,
        memory_identity=MemoryIdentity("EXTERNAL", address=0x1000, version=2, writer_idx=20))
    fnv_mem_ir.roots.update((mem_a, mem_b))
    mem_meta = semantic_recovery_pipeline(fnv_mem_ir, level="canonical")
    mem_groups = mem_meta["fnv_diagnostics"].get("relaxed_memory_equivalence_groups", [])
    assert any(g.get("status") == "BLOCKED_DIFFERENT_MEMORYSSA_VERSION" for g in mem_groups), mem_groups

    # A v526/v532-like network remains a conservative BITSELECT when the two
    # memory versions differ, but diagnostics show that proving equality would
    # unlock the stronger XOR form.
    relax_ir = SemanticIR()
    relax_a = relax_ir.input(64, "relax_a")
    relax_m1 = relax_ir.add("MEM_INPUT", 64,
        memory_identity=MemoryIdentity("EXTERNAL", address=0x2000, version=1))
    relax_m2 = relax_ir.add("MEM_INPUT", 64,
        memory_identity=MemoryIdentity("EXTERNAL", address=0x2000, version=2))
    relax_left = relax_ir.make("AND", 64, (relax_a, relax_ir.make("NOT", 64, (relax_m1,))))
    relax_right = relax_ir.make("AND", 64, (relax_ir.make("NOT", 64, (relax_a,)), relax_m2))
    relax_root = relax_ir.make("OR", 64, (relax_left, relax_right))
    relax_ir.roots.add(relax_root)
    relax_meta = semantic_recovery_pipeline(relax_ir, level="canonical")
    assert relax_ir.nodes[relax_root].op == "BITSELECT", relax_ir.nodes[relax_root]
    assert any(x.get("node") == relax_root and x.get("would_rewrite_to") == "XOR"
               for x in relax_meta["fnv_diagnostics"].get("relaxed_boolean_candidates", [])), relax_meta["fnv_diagnostics"]

    # V18.1: cheap construction-time canonicalization must work even without
    # semantic_recovery_pipeline(), because large traces commonly use
    # --recovery-level none.
    eager = SemanticIR()
    ea, eb = eager.input(64, "ea"), eager.input(64, "eb")
    e_mismatch0 = eager.make("AND", 64, (ea, eager.make("NOT", 64, (eb,))))
    e_mismatch1 = eager.make("AND", 64, (eager.make("NOT", 64, (ea,)), eb))
    e_xnor = eager.make("AND", 64, (eager.make("NOT", 64, (e_mismatch0,)), eager.make("NOT", 64, (e_mismatch1,))))
    assert eager.nodes[e_xnor].op == "XNOR", eager.nodes[e_xnor]

    e_xor = eager.make("AND", 64, (eager.make("OR", 64, (ea, eb)), eager.make("NOT", 64, (eager.make("AND", 64, (ea, eb)),))))
    assert eager.nodes[e_xor].op == "XOR", eager.nodes[e_xor]

    e_zext = eager.make("ZEXT", 64, (ea,))
    assert e_zext == ea

    e_s24 = eager.make("LSHR", 64, (ea, eager.const(64, 0x18)))
    e_s48 = eager.make("LSHR", 64, (e_s24, eager.const(64, 0x18)))
    assert eager.nodes[e_s48].op == "LSHR" and eager.const_value(eager.nodes[e_s48].args[1]) == 0x30, eager.nodes[e_s48]
    e_zero_shift = eager.make("LSHR", 64, (eager.make("LSHR", 64, (ea, eager.const(64, 40))), eager.const(64, 40)))
    assert eager.const_value(e_zero_shift) == 0

    e_mask = eager.input(64, "mask")
    e_common = eager.make("OR", 64, (eager.make("AND", 64, (e_mask, ea)), eager.make("AND", 64, (e_mask, eager.make("NOT", 64, (ea,))))))
    assert e_common == e_mask, (e_common, eager.nodes.get(e_common))

    e_coeff = eager.input(64, "coeff")
    e_comp_products = eager.make("ADD", 64, (eager.make("MUL", 64, (e_coeff, ea)), eager.make("MUL", 64, (e_coeff, eager.make("NOT", 64, (ea,))))))
    assert eager.nodes[e_comp_products].op == "NEG" and eager.nodes[e_comp_products].args == (e_coeff,), eager.nodes[e_comp_products]

    # Exact regression from the supplied frame: the entire v_473/v_476 mixer is
    # constant once opposite coefficients and the x=(x&y)+(x&~y) partition are
    # recognized.
    v473 = SemanticIR()
    vx, vy = v473.input(64, "slot_pB78"), v473.input(64, "slot_pB28")
    vk = 0xC2A529090CBB28ED
    vnk = (-vk) & MASK64
    v2k = (2 * vk) & MASK64
    va = v473.make("AND", 64, (vx, v473.make("NOT", 64, (vy,))))
    vterm0 = v473.make("MUL", 64, (v473.const(64, vk), v473.make("NOT", 64, (va,))))
    vmid = v473.make("ADD", 64, (
        v473.make("MUL", 64, (vx, v473.const(64, vk))),
        v473.make("MUL", 64, (v473.make("AND", 64, (vx, vy)), v473.const(64, vnk))),
    ))
    vroot = v473.make("ADD", 64, (vterm0, v473.make("ADD", 64, (vmid, v473.const(64, v2k)))))
    assert v473.const_value(vroot) == vk, (hex(v473.const_value(vroot) or 0), v473.nodes.get(vroot))

    print("V18.1 self-test: PASS")
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="V18 algebraic/FNV-diagnostic logical-value/provenance-backed semantic reducer")
    ap.add_argument("--trace64", type=Path, default=Path("out/steps_full_trace.trace64"))
    ap.add_argument("--semantic-events", type=Path, default=Path("out/triton_trace64_full/semantic_events.jsonl"))
    ap.add_argument("--events-csv", type=Path, default=Path("out/callstack_v11_trace64.events.csv"))
    ap.add_argument("--facts-json", type=Path, default=Path("v23_detailed_facts.json"))
    ap.add_argument("--image", type=Path, default=Path("data/drivers/target_driver.sys"), help="optional PE, used only to classify static-image memory")
    ap.add_argument("--frames", default="5,7,9,11", help="comma-separated frame ids, or all")
    ap.add_argument("--fold-repeats", action="store_true", help="skip duplicate repeat occurrences before semantic lowering")
    ap.add_argument("--frame3-safe", action="store_true", help="bound frame-3 recovery and fold its observed repeats")
    ap.add_argument("--no-frame3-safe", action="store_true", help="disable automatic frame-3 safety (may require excessive memory)")
    ap.add_argument("--structure-only", action="store_true")
    ap.add_argument("--semantic-start-index", default="auto", help="Trace64 idx represented by line 1; default auto-detect")
    ap.add_argument(
        "--compact-rows", action=argparse.BooleanOptionalAction, default=True,
        help="project semantic JSONL rows to the fields used by lowering (default: on); use --no-compact-rows for forensic runs",
    )
    ap.add_argument("--macro-cache", type=Path, default=None)
    ap.add_argument("--no-macros", action="store_true")
    ap.add_argument("--rebuild-macro-cache", action="store_true")
    ap.add_argument("--verify-samples", type=int, default=16)
    ap.add_argument("--allow-trace-fold", action="store_true", help="EXPERIMENTAL: permit TRACE_CORROBORATED constants to fold; default is conservative/off")
    ap.add_argument("--recovery-level", choices=RECOVERY_LEVELS, default="full",
                    help="recovery stages to execute (default: full)")
    ap.add_argument("--stop-after", choices=STOP_AFTER, default="render",
                    help="stop after a materialized stage with an explicit diagnostic (default: render)")
    ap.add_argument("--out-dir", type=Path, default=Path("pseudo-v18"))
    ap.add_argument("--slice-rip", action="append", default=[], help="emit dependency slice(s) for nodes originating at this RIP; may repeat")
    ap.add_argument("--slice-node", action="append", default=[], help="emit dependency slice(s) for explicit SemNode id; may repeat")
    ap.add_argument("--address-hints", type=Path, default=None, help="optional navigation-only JSON hints; never used as proof")
    ap.add_argument("--semantic-findings", type=Path, default=None, help="optional corroborated project findings (width specializations / named phase boundaries)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    out = args.out_dir
    for sub in ("functions", "audit", "ir", "metrics", "cache"):
        out.joinpath(sub).mkdir(parents=True, exist_ok=True)
    write_helpers(out / "semantic_helpers.h")
    address_hints = load_address_hints(args.address_hints)
    semantic_findings = load_semantic_findings(args.semantic_findings)
    (out / "ir" / "address_hints_loaded.json").write_text(json.dumps({f"0x{k:X}": v for k, v in sorted(address_hints.items())}, indent=2), encoding="utf-8")
    findings_dump = {
        "width_specializations": {f"0x{k:X}": v for k, v in sorted((semantic_findings.get("width_specializations") or {}).items())},
        "phase_boundaries": semantic_findings.get("phase_boundaries") or [],
    }
    (out / "ir" / "semantic_findings_loaded.json").write_text(json.dumps(findings_dump, indent=2), encoding="utf-8")

    if args.events_csv.exists():
        events = load_control_csv(args.events_csv)
    else:
        events = cf.load_trace64_events(args.trace64)
        cf.mark_pad_calls(events)
        cf.mark_call_ret_opaque_chains(events)
    control_by_idx = {((event.tid or 0), event.idx): event for event in events}
    frames, by_id = reconstruct_thread_aware(events)
    blocks = build_blocks(events, frames)
    owner_spans = semantic_owner_spans(events)
    repeats = detect_event_repeat_regions(events)

    if str(args.frames).strip().lower() == "all":
        selected = set(by_id)
    else:
        selected = {int(x) for x in args.frames.split(",") if x.strip()}
    frame3_safe = frame3_safe_enabled(selected, args.frame3_safe, args.no_frame3_safe)
    fold_repeats = args.fold_repeats or frame3_safe
    selected_repeats = [x for x in repeats if x.frame_id in selected]
    skip = repeat_skip_ranges(repeats, selected) if fold_repeats else {}

    structure = {
        "control_events": len(events),
        "thread_aware_frames": len(frames),
        "dynamic_blocks": len(blocks),
        "repeat_regions": [asdict(x) for x in repeats],
        "selected_frames": sorted(selected),
        "fold_repeats": fold_repeats,
        "frame3_safe": frame3_safe,
        "repeat_dynamic_instructions": sum(x.total_dynamic_instructions for x in selected_repeats),
        "repeat_representative_instructions": sum(x.representative_dynamic_instructions for x in selected_repeats),
        "repeat_rows_skippable": sum(sum(b - a + 1 for a, b in x.occurrence_ranges[1:]) for x in selected_repeats),
    }
    (out / "ir" / "repeat_regions.json").write_text(json.dumps([asdict(x) for x in repeats], indent=2), encoding="utf-8")
    (out / "ir" / "repeat_skips.json").write_text(json.dumps({str(k): v for k, v in skip.items()}, indent=2), encoding="utf-8")
    (out / "metrics" / "structure.json").write_text(json.dumps(structure, indent=2), encoding="utf-8")
    if args.structure_only:
        print(json.dumps(structure, indent=2))
        return 0

    facts = FactDB()
    facts.load_json(args.facts_json if args.facts_json.exists() else None)

    macro_cache = args.macro_cache or (out / "cache" / "v23_semantic_macros.json")
    macro_specs: list[MacroSpec] = []
    macro_summary: dict[str, Any] = {}
    if not args.no_macros:
        macro_specs, macro_summary = build_v23_macro_catalog(
            args.trace64, macro_cache, facts, args.verify_samples, args.rebuild_macro_cache,
        )
    (out / "ir" / "semantic_macro_catalog.json").write_text(json.dumps({"summary": macro_summary, "specs": [asdict(x) for x in macro_specs]}, indent=2), encoding="utf-8")
    (out / "ir" / "facts_snapshot.json").write_text(json.dumps(facts.summary(), indent=2), encoding="utf-8")

    image_base = image_size = None
    if v23 is not None and args.image.exists():
        try:
            pe = v23.parse_pe(args.image.read_bytes())
            image_base, image_size = pe.image_base, pe.size_of_image
        except Exception:
            pass

    if args.semantic_start_index == "auto":
        line_base = detect_semantic_start_index(args.semantic_events)
    else:
        line_base = int(args.semantic_start_index, 0)

    summaries: list[dict[str, Any]] = []
    all_stack_regions: list[dict[str, Any]] = []
    all_stack_signatures: list[dict[str, Any]] = []
    all_semantic_call_groups: list[dict[str, Any]] = []
    all_state_analyzer_candidates: list[dict[str, Any]] = []
    all_state_predicates: list[dict[str, Any]] = []
    all_state_slots: list[dict[str, Any]] = []
    all_packed_word_decompose: list[dict[str, Any]] = []
    all_byte_fold_chains: list[dict[str, Any]] = []
    all_candidate_mining: dict[str, Any] = {}
    all_compression: dict[str, Any] = {}
    template_groups: dict[str, list[int]] = defaultdict(list)

    # These outputs can be much larger than the final reports.  Keep their
    # complete contents on disk instead of retaining every frame's records.
    memoryssa_out = JsonlWriter(out / "ir" / "memoryssa.jsonl")
    memory_uses_out = JsonlWriter(out / "ir" / "memoryssa_uses.jsonl")
    provenance_out = JsonlWriter(out / "ir" / "provenance.jsonl")
    slices_out = JsonArrayWriter(out / "ir" / "dependency_slices.json")
    decisions_out = JsonArrayWriter(out / "ir" / "control_decisions.json")
    effective_decisions_out = JsonArrayWriter(out / "ir" / "control_decisions_effective.json")
    dispatches_out = JsonArrayWriter(out / "ir" / "dispatches.json")
    effective_dispatches_out = JsonArrayWriter(out / "ir" / "dispatches_effective.json")
    sensitivity_out = JsonObjectWriter(out / "ir" / "sensitivity.json")
    recovery_out = JsonObjectWriter(out / "ir" / "semantic_recovery.json")
    flag_projection_out = JsonObjectWriter(out / "ir" / "flag_projection_diagnostics.json")
    rotate_diagnostic_out = JsonObjectWriter(out / "ir" / "rotate_diagnostics.json")
    byte_recovery_out = JsonObjectWriter(out / "ir" / "byte_recovery_diagnostics.json")
    boundary_gap_out = JsonObjectWriter(out / "ir" / "dispatch_boundary_gaps.json")
    fixed_point_out = JsonObjectWriter(out / "ir" / "fixed_point_diagnostics.json")
    fnv_diagnostic_out = JsonObjectWriter(out / "ir" / "fnv_diagnostics.json")
    div_specializations_out = JsonArrayWriter(out / "ir" / "div_width_specializations.json")

    for frame_id in sorted(selected):
        frame = by_id.get(frame_id)
        if frame is None:
            continue
        # Range-read and lower one frame at a time.  In particular, do not keep
        # the full semantic-events representation for all selected frames.
        rows_by_frame, row_stats = frame_rows(
            args.semantic_events, {frame_id}, by_id, owner_spans, skip, line_base,
            compact=args.compact_rows,
        )
        rows = rows_by_frame.get(frame_id, [])
        observed = row_stats.get(f"frame_{frame_id}_observed_rows", len(rows))
        skipped = row_stats.get(f"frame_{frame_id}_repeat_rows_skipped", 0)
        frame_blocks = [b for b in blocks if b.frame_id == frame_id and (b.incoming_event.tid or 0) == frame.tid]
        rss_checkpoint("rows", frame=frame_id, rows=len(rows), observed=observed)
        if args.stop_after == "rows":
            print(f"[V18 STOP] frame={frame_id} stage=rows rows={len(rows)}; no lowering performed", flush=True)
            return 0
        if observed > 0 and not rows:
            raise RuntimeError(
                f"frame {frame_id} has {observed} observed instructions but zero semantic rows. "
                f"semantic-start-index={line_base}; check the semantic-events slice/index base."
            )
        frame_loops = [x for x in repeats if x.frame_id == frame_id and x.tid == frame.tid] if fold_repeats else []
        def stream_memory_use(use: MemoryUse, current_frame: int = frame_id, current_tid: int = frame.tid) -> None:
            memory_uses_out.append({
                "frame_id": current_frame, "tid": current_tid, "node_id": use.node_id,
                "identity": asdict(use.identity), "size": use.size, "idx": use.idx,
                "rip": f"0x{use.rip:X}", "resolution": use.resolution,
                "writer_nodes": list(use.writer_nodes), "writer_indices": list(use.writer_indices),
                "writer_rips": [f"0x{x:X}" for x in use.writer_rips],
                "region": use.region, "source": use.source,
            })

        ir, diag, memssa = lower_rows(
            rows, frame, facts, macro_specs, frame_loops, image_base, image_size, args.allow_trace_fold,
            bounded_recovery=False, recovery_level="none", memory_use_sink=stream_memory_use,
            retain_memory_uses=False,
        )
        rss_checkpoint("lower", frame=frame_id, rows=len(rows), nodes=len(ir.nodes),
                       memdefs=len(ir.memory_defs), uses=diag.get("memory_uses", 0))
        if args.stop_after == "lower":
            print(f"[V18 STOP] frame={frame_id} stage=lower rows={len(rows)} nodes={len(ir.nodes)}", flush=True)
            return 0
        recovery_level = args.recovery_level
        if args.stop_after in {"canonical", "predicates", "templates"}:
            recovery_level = args.stop_after
        recovery = semantic_recovery_pipeline(ir, bounded=frame3_safe, level=recovery_level)
        diag["semantic_recovery_passes"] = len(recovery["pipeline"])
        diag["semantic_recovery_aliases"] = len(recovery.get("aliases", []))
        diag["semantic_recovery_predicates"] = len(recovery.get("predicates", []))
        diag["semantic_recovery_memory_clusters"] = len(recovery.get("memory_clusters", []))
        diag["fingerprint_seed_count"] = recovery.get("fingerprint_seed_count", 0)
        diag["fingerprint_count"] = len(recovery.get("fingerprints", {}).get("semantic_alpha", {}))
        diag["template_cluster_count"] = len(recovery.get("semantic_clusters", []))
        diag["zero_arity_gap_count"] = len(recovery.get("zero_arity_gaps", []))
        diag["zero_arity_gap_occurrences"] = sum(int(g.get("occurrence_count", 0)) for g in recovery.get("zero_arity_gaps", []))
        diag["state_analyzer_candidate_count"] = len(recovery.get("state_analyzer_candidates", []))
        diag["graph_invariant_failures"] = len(ir.graph_invariant_failures())
        diag["rotate_metrics"] = dict(recovery.get("shift_count_nf_stats", {}))
        diag["rotate_diagnostics"] = recovery.get("rotate_diagnostics", [])
        diag["bitvector_boolean_metrics"] = dict(recovery.get("bitvector_boolean_stats", {}))
        reachable_now = ir.reachable()
        diag["gs_origin_rips"] = sorted({f"0x{rip:X}" for nid in reachable_now
                                          for rip in ir.nodes[nid].origin_rips if ir.nodes[nid].op == "GS_LOAD64"})
        diag["gs_field_zero_test_count"] = sum(1 for nid in reachable_now if ir.nodes[nid].op == "GS_FIELD_ZERO_TEST64")
        diag["gs_field_sign_test_count"] = sum(1 for nid in reachable_now if ir.nodes[nid].op == "GS_FIELD_SIGN_TEST64")
        diag["high32_zero_guard_count"] = sum(1 for nid in reachable_now if ir.nodes[nid].op == "HIGH32_ZERO_GUARD")
        diag["flag_projection_summary"] = recovery.get("flag_projection_summary", {})
        diag["flag_projection_gap_count"] = len(recovery.get("flag_projection_gaps", []))
        diag["fixed_point_budget_exhausted"] = bool(recovery.get("fixed_point_budget_exhausted"))
        diag["fixed_point_rounds_used"] = recovery.get("fixed_point_rounds_used", 0)
        diag["fixed_point_converged"] = recovery.get("fixed_point_converged", False)
        diag["raw_reachable_unresolved_nodes"] = recovery.get("gap_metrics", {}).get("raw_reachable_unresolved_nodes", 0)
        diag["logical_unresolved_root_classes"] = recovery.get("gap_metrics", {}).get("logical_unresolved_root_classes", 0)
        diag["physical_unresolved_origins"] = recovery.get("gap_metrics", {}).get("physical_unresolved_origins", 0)
        diag["proven_byte_view_count"] = len(recovery.get("proven_byte_views", []))
        diag["serial_byte_state_chain_count"] = len(recovery.get("serial_byte_state_chain_candidates", []))
        diag["dispatch_boundary_gap_count"] = len(recovery.get("dispatch_boundary_gaps", []))
        diag["graph_rewrite_metrics"] = recovery.get("graph_rewrite_metrics", {})
        diag["fnv_factorization_summary"] = recovery.get("fnv_factorization_summary", {})
        diag["fnv_factorization_count"] = len(recovery.get("fnv_factorizations", []))
        diag["fnv_relaxed_memory_group_count"] = len((recovery.get("fnv_diagnostics") or {}).get("relaxed_memory_equivalence_groups", []))
        diag["frame_boundary_load_cse"] = len(recovery.get("frame_boundary_loads", []))
        flag_projection_out.set(str(frame_id), {
            "summary": recovery.get("flag_projection_summary", {}),
            "diagnostics": recovery.get("flag_projection_diagnostics", []),
            "gaps": recovery.get("flag_projection_gaps", []),
        })
        rotate_diagnostic_out.set(str(frame_id), {
            "stats": dict(recovery.get("shift_count_nf_stats", {})),
            "samples": recovery.get("shift_count_nf_samples", []),
            "candidates": list(recovery.get("rotate_candidates", {}).values()),
            "candidate_chains": recovery.get("rotate_candidate_chains", []),
            "diagnostics": recovery.get("rotate_diagnostics", []),
        })
        byte_recovery_out.set(str(frame_id), {
            "summary": recovery.get("byte_recovery_summary", {}),
            "shifted_suffix_views": recovery.get("shifted_suffix_views", []),
            "low8_dependency_views": recovery.get("low8_dependency_views", []),
            "proven_byte_views": recovery.get("proven_byte_views", []),
            "serial_byte_state_chain_candidates": recovery.get("serial_byte_state_chain_candidates", []),
            "serial_packed_word_rounds": recovery.get("serial_packed_word_rounds", []),
        })
        boundary_gap_out.set(str(frame_id), recovery.get("dispatch_boundary_gaps", []))
        fnv_diagnostic_out.set(str(frame_id), recovery.get("fnv_diagnostics", {
            "prime": FNV64_PRIME, "prime_hex": f"0x{FNV64_PRIME:X}",
            "conservative_mode": "EXACT_COMMON_FACTOR_ONLY", "hash_semantics_proven": False,
        }))
        fixed_point_out.set(str(frame_id), {
            "budget": recovery.get("fixed_point_budget"),
            "budget_exhausted": recovery.get("fixed_point_budget_exhausted"),
            "passes": recovery.get("fixed_point_passes", []),
            "rewrite_metrics": recovery.get("graph_rewrite_metrics", {}),
            "graph_invariant_failures": recovery.get("graph_invariant_failures", 0),
            "fixed_point_rounds_used": recovery.get("fixed_point_rounds_used", 0),
            "fixed_point_converged": recovery.get("fixed_point_converged", False),
        })
        rss_checkpoint(recovery_level, frame=frame_id, nodes=len(ir.nodes),
                       roots=len(ir.roots), predicates=len(recovery.get("predicates", [])),
                       fingerprints=len(recovery.get("fingerprints", {}).get("semantic_alpha", {})),
                       clusters=len(recovery.get("semantic_clusters", [])))
        if args.stop_after in {"canonical", "predicates", "templates"}:
            recovery_out.set(str(frame_id), recovery)
            print(f"[V18 STOP] frame={frame_id} stage={args.stop_after} nodes={len(ir.nodes)} roots={len(ir.roots)}", flush=True)
            return 0
        audit_printer = PseudoCPrinter(ir)
        audit_pseudo = audit_printer.render(frame, frame_loops, diag, observed, len(rows), len(frame_blocks))
        assert_useful_pseudo(audit_pseudo, frame_id, len(rows))
        (out / "audit" / f"fn_{frame.target:016X}_frame{frame_id}_audit.c").write_text(audit_pseudo, encoding="utf-8")

        _call_group_t0 = time.perf_counter()
        call_groups, semantic_call_map = semantic_call_groups(ir, control_by_idx)
        diag["semantic_call_grouping_seconds"] = round(time.perf_counter() - _call_group_t0, 6)
        for group in call_groups:
            group["frame_id"] = frame_id
            group["tid"] = frame.tid
        all_semantic_call_groups.extend(call_groups)
        frame_phase_boundaries = bind_phase_boundaries_to_rows(rows, semantic_findings)
        printer = CompactPseudoCPrinter(
            ir, control_by_idx, address_hints, semantic_call_map,
            semantic_findings.get("width_specializations") or {}, frame_phase_boundaries,
        )
        pseudo = printer.render(frame, frame_loops, diag, observed, len(rows), len(frame_blocks))
        assert_useful_pseudo(pseudo, frame_id, len(rows))
        fn_path = out / "functions" / f"fn_{frame.target:016X}_frame{frame_id}.c"
        fn_path.write_text(pseudo, encoding="utf-8")
        decisions = control_decision_records(ir, printer)
        dispatches = dispatch_records(ir, printer)
        for rec in decisions:
            rec["frame_id"] = frame_id
            rec["tid"] = frame.tid
        for rec in dispatches:
            rec["frame_id"] = frame_id
            rec["tid"] = frame.tid
        for decision in decisions:
            decisions_out.append(decision)
            if decision.get("decision_class") not in {"CONSTANT_PROVEN", "WIDTH_SPECIALIZATION_PROVEN"}:
                effective_decisions_out.append(decision)
            if str(decision.get("decision_class", "")).startswith("WIDTH_SPECIALIZATION_"):
                div_specializations_out.append(decision)
        for dispatch in dispatches:
            dispatches_out.append(dispatch)
            if dispatch.get("dispatch_class") not in {"ENCODED_DIRECT_VALIDATED"}:
                effective_dispatches_out.append(dispatch)
        for reg in ir.stack_frame_regions:
            rec = dict(reg)
            for key in ("start_rip", "alloc_rip", "dealloc_rip", "end_rip"):
                if rec.get(key) is not None:
                    rec[key] = f"0x{int(rec[key]):X}"
            rec["frame_id"] = frame_id
            rec["tid"] = frame.tid
            all_stack_regions.append(rec)
        for sig in ir.stack_frame_signatures:
            rec = json.loads(json.dumps(sig))
            for owner in rec.get("owners", []):
                if owner.get("start_rip") is not None:
                    owner["start_rip"] = f"0x{int(owner['start_rip']):X}"
            rec["frame_id"] = frame_id
            rec["tid"] = frame.tid
            all_stack_signatures.append(rec)
        all_compression[str(frame_id)] = dict(printer.compression_stats)
        recovery_out.set(str(frame_id), ir.recovery_metadata)
        for candidate in ir.recovery_metadata.get("state_analyzer_candidates", []):
            record = dict(candidate)
            record["frame_id"] = frame_id
            record["tid"] = frame.tid
            all_state_analyzer_candidates.append(record)
        for key, target in (("state_predicates", all_state_predicates),
                            ("state_slots", all_state_slots),
                            ("packed_word_decompose", all_packed_word_decompose)):
            for item in ir.recovery_metadata.get(key, []):
                record = dict(item)
                record["frame_id"] = frame_id
                record["tid"] = frame.tid
                target.append(record)
        all_byte_fold_chains.extend(
            {**dict(item), "frame_id": frame_id, "tid": frame.tid}
            for item in ir.recovery_metadata.get("byte_fold_chains", [])
        )
        all_candidate_mining[str(frame_id)] = ir.recovery_metadata.get("candidate_mining", {})

        sensitivity = sensitivity_report(ir)
        sensitivity_out.set(str(frame_id), sensitivity)
        for rec in provenance_records(ir, printer):
            rec["frame_id"] = frame_id
            rec["tid"] = frame.tid
            provenance_out.append(rec)

        for mdef in ir.memory_defs:
            memoryssa_out.append({
                "frame_id": frame_id, "tid": frame.tid,
                "node_id": mdef.node_id, "value_node": mdef.value_node,
                "identity": asdict(mdef.identity), "size": mdef.size,
                "idx": mdef.idx, "rip": f"0x{mdef.rip:X}", "region": mdef.region,
            })
        slice_roots: set[int] = set()
        for raw in args.slice_node:
            nid = int(str(raw), 0)
            if nid in ir.nodes:
                slice_roots.add(nid)
        for raw in args.slice_rip:
            srip = int(str(raw), 0)
            slice_roots.update(nid for nid, n in ir.nodes.items() if srip in n.origin_rips)
        if slice_roots:
            sliced = dependency_slice(ir, sorted(slice_roots), printer)
            sliced["frame_id"] = frame_id
            sliced["tid"] = frame.tid
            slices_out.append(sliced)

        thash = function_template_hash(ir)
        template_groups[thash].append(frame_id)
        summary = {
            "frame_id": frame_id,
            "tid": frame.tid,
            "entry": f"0x{frame.target:X}",
            "ret": f"0x{frame.ret_src:X}" if frame.ret_src else None,
            "observed_instructions": observed,
            "rows_lowered": len(rows),
            "repeat_rows_skipped": skipped,
            "dynamic_blocks": len(frame_blocks),
            "macro_hits": dict(ir.macro_hits),
            "macro_raw_rows_collapsed": dict(ir.macro_raw_rows_collapsed),
            "semantic_template_hash": thash,
            "semantic_recovery_template": ir.recovery_metadata.get("template_fingerprint"),
            "semantic_io_signature": ir.recovery_metadata.get("io_signature", {}),
            "memory_use_records": diag.get("memory_uses", 0),
            "memory_use_count": diag.get("memory_uses", 0),
            "leaf_cache": ir.leaf_cache_stats(),
            "pseudo_statement_candidates": sum(1 for nid in printer.reachable if ir.nodes[nid].op in {"MEMDEF", "STORE_EXT", "CALL", "RETURN", "JCC", "JUMP"} and not (ir.nodes[nid].op == "MEMDEF" and printer.inlineable_memdef(nid))),
            "compact_statements_emitted": printer.compression_stats.get("semantic_statements_emitted", 0),
            "named_predicates": len(decisions),
            "constant_predicates": sum(1 for d in decisions if d.get("decision_class") == "CONSTANT_PROVEN"),
            "width_specialization_predicates": sum(1 for d in decisions if str(d.get("decision_class", "")).startswith("WIDTH_SPECIALIZATION_")),
            "width_specialization_proven": sum(1 for d in decisions if d.get("decision_class") == "WIDTH_SPECIALIZATION_PROVEN"),
            "width_specialization_candidates": sum(1 for d in decisions if d.get("decision_class") == "WIDTH_SPECIALIZATION_CANDIDATE"),
            "behavioral_predicates": sum(1 for d in decisions if d.get("decision_class") not in {"CONSTANT_PROVEN", "WIDTH_SPECIALIZATION_PROVEN", "WIDTH_SPECIALIZATION_CANDIDATE"}),
            "effective_predicates": sum(1 for d in decisions if d.get("decision_class") not in {"CONSTANT_PROVEN", "WIDTH_SPECIALIZATION_PROVEN"}),
            "unknown_predicates": sum(1 for d in decisions if d.get("contains_unknown") and not str(d.get("decision_class", "")).startswith("WIDTH_SPECIALIZATION_")),
            "model_gap_predicates": sum(1 for d in decisions if d.get("decision_class") == "MODEL_GAP_DEPENDENT"),
            "symbolic_input_predicates": sum(1 for d in decisions if d.get("decision_class") == "SYMBOLIC_INPUT_DEPENDENT"),
            "loop_carry_predicates": sum(1 for d in decisions if d.get("decision_class") == "LOOP_CARRY_DEPENDENT"),
            "indirect_dispatches": len(dispatches),
            "encoded_direct_candidates": sum(1 for d in dispatches if str(d.get("dispatch_class", "")).startswith("ENCODED_DIRECT_")),
            "encoded_direct_validated": sum(1 for d in dispatches if d.get("dispatch_class") == "ENCODED_DIRECT_VALIDATED"),
            "encoded_direct_mismatches": sum(1 for d in dispatches if d.get("dispatch_class") == "ENCODED_DIRECT_VALIDATION_MISMATCH"),
            "encoded_direct_unvalidated": sum(1 for d in dispatches if d.get("dispatch_class") == "ENCODED_DIRECT_UNVALIDATED"),
            "encoded_direct_jumps": sum(1 for d in dispatches if d.get("dispatch_class") == "ENCODED_DIRECT_VALIDATED"),
            "effective_dispatches": sum(1 for d in dispatches if d.get("dispatch_class") != "ENCODED_DIRECT_VALIDATED"),
            "stack_frame_regions": len(ir.stack_frame_regions),
            "stack_frame_signatures": len(ir.stack_frame_signatures),
            "frame_boundary_accesses": diag.get("frame_boundary_accesses", 0),
            "parent_stack_accesses": diag.get("parent_stack_accesses", 0),
            "semantic_call_groups": sum(1 for g in call_groups if g.get("semantic_duplicate")),
            "call_signature_candidates": sum(1 for g in call_groups if g.get("group_class") == "CROSS_TARGET_SIGNATURE_CANDIDATE"),
            "semantic_call_occurrences_grouped": sum(int(g.get("occurrence_count", 0)) for g in call_groups if g.get("semantic_duplicate")),
            "phase_boundaries": len(frame_phase_boundaries),
            "semantic_call_physical_targets_grouped": sum(int(g.get("physical_target_count", 0)) for g in call_groups if g.get("semantic_duplicate")),
             "compression_stats": dict(printer.compression_stats),
             "zero_arity_gaps": ir.recovery_metadata.get("zero_arity_gaps", []),
             "zero_arity_gap_occurrences": sum(int(g.get("occurrence_count", 0)) for g in ir.recovery_metadata.get("zero_arity_gaps", [])),
             "frame_boundary_loads": ir.recovery_metadata.get("frame_boundary_loads", []),
             "logical_graph_summary": ir.recovery_metadata.get("logical_graph_summary", {}),
             "gap_metrics": ir.recovery_metadata.get("gap_metrics", {}),
             "unresolved_root_classes": ir.recovery_metadata.get("unresolved_root_classes", {}),
             "candidate_mining": ir.recovery_metadata.get("candidate_mining", {}),
             "state_analyzer_candidate_count": len(ir.recovery_metadata.get("state_analyzer_candidates", [])),
             "graph_invariant_failures": diag.get("graph_invariant_failures", 0),
             "rotate_metrics": diag.get("rotate_metrics", {}),
             "rotate_diagnostics": diag.get("rotate_diagnostics", []),
             "byte_recovery_summary": ir.recovery_metadata.get("byte_recovery_summary", {}),
             "fixed_point_rounds_used": ir.recovery_metadata.get("fixed_point_rounds_used", 0),
             "fixed_point_converged": ir.recovery_metadata.get("fixed_point_converged", False),
             "graph_rewrite_metrics": ir.recovery_metadata.get("graph_rewrite_metrics", {}),
             "gs_origin_rips": diag.get("gs_origin_rips", []),
             "gs_field_zero_test_count": diag.get("gs_field_zero_test_count", 0),
             "bitvector_boolean_metrics": diag.get("bitvector_boolean_metrics", {}),
            "semantic_recovery": {
                "passes": ir.recovery_metadata.get("pipeline", []),
                "aliases": len(ir.recovery_metadata.get("aliases", [])),
                "predicates": len(ir.recovery_metadata.get("predicates", [])),
                "state_slots": len(ir.recovery_metadata.get("state_slots", [])),
                "template_fingerprint": ir.recovery_metadata.get("template_fingerprint"),
                "clusters": len(ir.recovery_metadata.get("semantic_clusters", [])),
            },
            **dict(diag),
        }
        summary["logical_graph_summary"].update({
            "shared_values_materialized": len(printer.shared_value_names),
            "shared_predicates_materialized": len({name for name in printer.shared_predicate_names.values()}),
            "aliases_hidden_in_compact": max(len(ir.recovery_metadata.get("aliases", [])), printer.compression_stats.get("copy_aliases_hidden", 0) + printer.compression_stats.get("complement_materializations_hidden", 0)),
            "zero_arity_gap_count": len(ir.recovery_metadata.get("zero_arity_gaps", [])),
            "zero_arity_gap_occurrences": sum(int(g.get("occurrence_count", 0)) for g in ir.recovery_metadata.get("zero_arity_gaps", [])),
            "state_analyzer_candidate_count": len(ir.recovery_metadata.get("state_analyzer_candidates", [])),
        })
        summary["zero_arity_gaps"] = ir.recovery_metadata.get("zero_arity_gaps", [])
        summary["packed_source_view_groups"] = ir.recovery_metadata.get("packed_groups", [])
        summary["max_statement_chars"] = max((len(line) for line in pseudo.splitlines()), default=0)
        summary["macro_hits"] = dict(ir.macro_hits)
        summary["macro_raw_rows_collapsed"] = dict(ir.macro_raw_rows_collapsed)
        summary["macro_raw_rows_collapsed_count"] = int(diag.get("macro_raw_rows_collapsed", 0))
        summaries.append(summary)
        rss_checkpoint("render", frame=frame_id, rows=len(rows), nodes=len(ir.nodes),
                       memdefs=len(ir.memory_defs), uses=diag.get("memory_uses", 0),
                       leaves=ir.leaf_cache_stats().get("unique_leaves", 0),
                       seeds=recovery.get("fingerprint_seed_count", 0),
                       fingerprints=len(recovery.get("fingerprints", {}).get("semantic_alpha", {})),
                       clusters=len(recovery.get("semantic_clusters", [])))

        # Drop the frame-sized graph, rows, printer memo tables and derived
        # records before range-reading the next frame.  The aggregate reports
        # above are already durable or contain only small summaries.
        del rows_by_frame, rows, ir, memssa, audit_printer, printer
        del sensitivity, decisions, dispatches, call_groups

    write_jsonl(out / "ir" / "function_summaries.jsonl", summaries)
    memoryssa_out.close()
    memory_uses_out.close()
    provenance_out.close()
    slices_out.close()
    decisions_out.close()
    effective_decisions_out.close()
    dispatches_out.close()
    effective_dispatches_out.close()
    sensitivity_out.close()
    recovery_out.close()
    flag_projection_out.close()
    rotate_diagnostic_out.close()
    byte_recovery_out.close()
    boundary_gap_out.close()
    fixed_point_out.close()
    fnv_diagnostic_out.close()
    div_specializations_out.close()
    write_json(out / "ir" / "semantic_templates.json", {k: v for k, v in template_groups.items()})
    write_json(out / "ir" / "stack_frame_regions.json", all_stack_regions)
    write_json(out / "ir" / "stack_frame_signatures.json", all_stack_signatures)
    write_json(out / "ir" / "semantic_call_groups.json", all_semantic_call_groups)
    write_json(out / "ir" / "state_analyzer_candidates.json", all_state_analyzer_candidates)
    write_json(out / "ir" / "state_predicates.json", all_state_predicates)
    write_json(out / "ir" / "state_slots.json", all_state_slots)
    write_json(out / "ir" / "packed_word_decompose.json", all_packed_word_decompose)
    write_json(out / "ir" / "byte_fold_chains.json", all_byte_fold_chains)
    (out / "ir" / "packed_source_view_groups.json").write_text(json.dumps(
        {str(s["frame_id"]): s.get("packed_source_view_groups", []) for s in summaries}, indent=2
    ), encoding="utf-8")
    (out / "ir" / "semantic_phase_boundaries.json").write_text(json.dumps(semantic_findings.get("phase_boundaries") or [], indent=2), encoding="utf-8")
    write_json(out / "metrics" / "semantic_compression.json", all_compression)
    (out / "metrics" / "zero_arity_gaps.json").write_text(json.dumps(
        {str(s["frame_id"]): s.get("zero_arity_gaps", []) for s in summaries}, indent=2), encoding="utf-8")
    write_json(out / "metrics" / "frame_census.json", summaries)
    (out / "metrics" / "memory_scaling.json").write_text(json.dumps({
        "recovery_level": args.recovery_level, "stop_after": args.stop_after,
        "frames": [{"frame": s["frame_id"], "rows": s.get("rows_lowered", 0),
                     "nodes": s.get("ast_total", 0), "memdefs": s.get("frame_local_memdefs", 0) + s.get("external_memdefs", 0),
                     "uses": s.get("memory_use_records", 0), "leaves": s.get("leaf_cache", {}).get("unique_leaves", 0),
                     "seeds": s.get("fingerprint_seed_count", 0), "fingerprints": s.get("fingerprint_count", 0),
                     "clusters": s.get("semantic_recovery", {}).get("clusters", 0)} for s in summaries]
    }, indent=2), encoding="utf-8")
    write_json(out / "metrics" / "candidate_mining.json", all_candidate_mining)

    lines = [
         "# Semantic Reducer V18", "",
        f"Trace control events: {len(events)}",
        f"Thread-aware frames: {len(frames)}",
        f"Facts loaded: {facts.loaded}",
        f"Macro specs: {len(macro_specs)} ({sum(x.collapsible for x in macro_specs)} collapsible)",
        f"Macro catalog: {macro_summary.get('cache', 'unknown')}; mismatch={macro_summary.get('mismatch_reason', 'none')}",
        f"Repeat folding: {'enabled' if fold_repeats else 'disabled'}",
        f"Frame-3 safe mode: {'enabled' if frame3_safe else 'disabled'}",
        "Skipped repeat occurrences are listed in `ir/repeat_skips.json`; their dependencies are represented by LOOP/LOOP_CARRY nodes.", "",
        "| frame | observed | lowered | repeat skipped | reachable ops | compact stmts | predicates | const pred | effective pred | unknown pred | indirect jmp | encoded direct | effective dispatch | frame owners | frame sigs | boundary accesses | parent proven | semantic call groups | grouped call occ | template |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for s in summaries:
        lines.append(
            f"| {s['frame_id']} | {s['observed_instructions']} | {s['rows_lowered']} | {s['repeat_rows_skipped']} | "
            f"{s.get('ast_after_dce', 0)} | {s.get('compact_statements_emitted', 0)} | {s.get('named_predicates', 0)} | "
            f"{s.get('constant_predicates', 0)} | {s.get('effective_predicates', 0)} | {s.get('unknown_predicates', 0)} | "
            f"{s.get('indirect_dispatches', 0)} | {s.get('encoded_direct_jumps', 0)} | {s.get('effective_dispatches', 0)} | "
            f"{s.get('stack_frame_regions', 0)} | {s.get('stack_frame_signatures', 0)} | {s.get('frame_boundary_accesses', 0)} | {s.get('parent_stack_accesses', 0)} | "
            f"{s.get('semantic_call_groups', 0)} | {s.get('semantic_call_occurrences_grouped', 0)} | `{s['semantic_template_hash'][:12]}` |"
        )
    lines += ["", "## Repeated structure", ""]
    for rep in selected_repeats:
        lines.append(
            f"- frame {rep.frame_id}: `{rep.region_id}` = {rep.repeat_count} observed iterations × "
            f"{rep.representative_dynamic_instructions} instructions = {rep.total_dynamic_instructions}; "
            f"duplicate rows skippable={sum(b-a+1 for a,b in rep.occurrence_ranges[1:])}."
        )
    lines += ["", "## Semantic template dedup", ""]
    for h, frames_same in sorted(template_groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        lines.append(f"- `{h[:16]}`: frames {frames_same}")
    lines += ["", "## V18 semantic compression", ""]
    for s in summaries:
        lines.append(
            f"- frame {s['frame_id']}: {s.get('ast_after_dce', 0)} reachable SemNodes -> "
            f"{s.get('compact_statements_emitted', 0)} compact statements; "
            f"{s.get('named_predicates', 0)} predicates ({s.get('constant_predicates', 0)} constant, {s.get('width_specialization_proven', 0)} width-specialization proven, {s.get('width_specialization_candidates', 0)} width candidate, {s.get('effective_predicates', 0)} semantically effective, {s.get('model_gap_predicates', 0)} model-gap); "
            f"{s.get('indirect_dispatches', 0)} indirect JMP(s) = {s.get('encoded_direct_jumps', 0)} encoded-direct + {s.get('effective_dispatches', 0)} effective dispatch candidate(s); "
            f"{s.get('stack_frame_regions', 0)} stack-frame owner(s) in {s.get('stack_frame_signatures', 0)} structural signature(s), "
            f"{s.get('frame_boundary_accesses', 0)} frame-boundary access(es), {s.get('parent_stack_accesses', 0)} semantically proven parent access(es); "
            f"{s.get('semantic_call_groups', 0)} repeated semantic call group(s) covering {s.get('semantic_call_occurrences_grouped', 0)} call occurrence(s)."
        )
    lines += ["", "## Stack-frame recovery", ""]
    for sig in all_stack_signatures:
        lines.append(
            f"- frame {sig['frame_id']} `{sig['signature_id']}`: kind={sig['kind']}, locals=0x{int(sig['local_size']):X}, "
            f"saved=0x{int(sig['saved_bytes']):X}, boundary=0x{int(sig['boundary_delta']):X}, "
            f"lowered_occurrences={sig['lowered_occurrences']}, observed_occurrences={sig['observed_occurrences']}, "
            f"repeat_regions={sig.get('repeat_regions') or []}."
        )
    lines += ["", "## Semantic call dedup", ""]
    for group in all_semantic_call_groups:
        if not group.get("semantic_duplicate"):
            continue
        lines.append(
            f"- frame {group['frame_id']} `{group['group_id']}`: occurrences={group['occurrence_count']}, "
            f"physical_targets={group.get('physical_targets') or []}, frame_tokens={group.get('frame_tokens') or []}, "
            f"dispatch_context={group.get('dispatch_context')}."
        )
    lines += ["", "## Cross-target call signature candidates", ""]
    for group in all_semantic_call_groups:
        if group.get("group_class") != "CROSS_TARGET_SIGNATURE_CANDIDATE":
            continue
        lines.append(
            f"- frame {group['frame_id']} `{group['group_id']}`: occurrences={group['occurrence_count']}, "
            f"physical_targets={group.get('physical_targets') or []}, frame_tokens={group.get('frame_tokens') or []}, "
            f"dispatch_context={group.get('dispatch_context')}; candidate only until target/trampoline equivalence is proven."
        )
    lines += ["", "## DIV width specialization", ""]
    for s in summaries:
        lines.append(
            f"- frame {s['frame_id']}: proven={s.get('width_specialization_proven', 0)}, "
            f"candidate={s.get('width_specialization_candidates', 0)}, behavioral/model-gap={s.get('behavioral_predicates', 0)}/{s.get('model_gap_predicates', 0)}."
        )
    lines += ["", "## Named semantic boundaries", ""]
    for b in semantic_findings.get("phase_boundaries", []) or []:
        lines.append(f"- `{b.get('name')}` @0x{int(b.get('rip', 0)):X}: value={b.get('value')} interpretation={b.get('interpretation')}")
    lines += ["", "## STATE_ANALYZER_CANDIDATE", ""]
    for candidate in all_state_analyzer_candidates:
        source = candidate.get("source", {})
        lines.append(
            f"- frame {candidate.get('frame_id')} node {source.get('node')}: fanout={candidate.get('fanout')}, "
            f"predicates={candidate.get('counts', {}).get('predicates', 0)}, selects={candidate.get('counts', {}).get('selects', 0)}, "
            f"outputs={candidate.get('counts', {}).get('outputs', 0)}, consumers={candidate.get('counts', {}).get('consumers', 0)}, RIP range={candidate.get('rip_range')}."
        )
    lines += [
        "", "## Proof policy", "",
        "- STATIC_PROVEN / ALGEBRAIC_PROVEN facts may fold expressions.",
        "- TRACE_CORROBORATED / TRACE_ONLY remain observed-path annotations unless --allow-trace-fold is explicitly requested.",
        "- Macro spans with unmodelled live-outs remain catalog annotations and are not collapsed.",
        "- `body_rsp + boundary_delta == pre_prologue_rsp` is structural proof; semantic FRAME_PARENT promotion requires separate provenance and is never inferred from offset equality alone.",
        "- Pseudo-C is a semantic/audit representation of observed paths, not a compilable driver reconstruction.",
    ]
    (out / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"V18 wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
